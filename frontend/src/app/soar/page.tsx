"use client";

import { useCallback, useEffect, useState, type ReactNode } from "react";
import Link from "next/link";
import { RefreshCw } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseBadge,
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFactList,
  EnterpriseField,
  EnterpriseIconButton,
  EnterpriseModal,
  EnterprisePageHeader,
  EnterpriseQuickFilters,
  EnterpriseSection,
  EnterpriseSeverityBadge,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import ActionDecisionDialog, { type ActionDecision } from "@/components/soar/ActionDecisionDialog";
import ActionItem from "@/components/soar/ActionItem";
import RequestActionDialog from "@/components/soar/RequestActionDialog";
import { usePolling } from "@/components/soar/usePolling";
import { errorMessage, getJson, sendJson } from "@/lib/api";
import { fetchCurrentUser, getStoredUser, type AuthUser } from "@/lib/auth";
import { formatDateTime, humanizeLabel, relativeTime } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TONE_CLASSES, cx, type SocTone } from "@/lib/semantic-styles";
import {
  SOAR_ACTIVITY_CHANGED,
  isMoving,
  type SoarAction,
  type SoarAlert,
  type SoarSummary,
} from "@/lib/soar";

type Proposal = {
  id: number;
  title: string;
  description: string | null;
  action_type: string;
  risk_level: string;
  incident_id: number | null;
  case_id: number | null;
  reason: string | null;
  expected_impact: string | null;
  recommended_by_ai: boolean;
  created_by_username: string | null;
  submitted_at: string | null;
  payload_json: Record<string, unknown>;
};

type AlertView = "open" | "validated";
type ActionView = "open" | "closed";

type Decision =
  | { kind: "approve" | "reject"; proposal: Proposal }
  | { kind: "validate"; alert: SoarAlert };

const ALERT_TONES: Record<SoarAlert["severity"], SocTone> = {
  CRITICAL: "critical",
  WARNING: "warning",
  INFO: "neutral",
};

function proposalSource(proposal: Proposal) {
  if (proposal.incident_id) {
    return { href: `/incidents/${proposal.incident_id}`, label: `Incident #${proposal.incident_id}` };
  }
  if (proposal.case_id) return { href: `/cases/${proposal.case_id}`, label: `Case #${proposal.case_id}` };
  return null;
}

/** The address a network action is about, when the proposal names one. */
function proposalTarget(proposal: Proposal) {
  const value = proposal.payload_json?.source_ip;
  return typeof value === "string" && value ? value : null;
}

function alertTitle(alert: SoarAlert) {
  return alert.summary || alert.alert_name;
}

function Row({ children, actions }: { children: ReactNode; actions?: ReactNode }) {
  return (
    <li className="flex flex-col gap-3 py-4 first:pt-0 last:pb-0 md:flex-row md:items-start md:justify-between">
      <div className="min-w-0 space-y-1">{children}</div>
      {actions && <div className="flex shrink-0 flex-wrap gap-2">{actions}</div>}
    </li>
  );
}

export default function SoarActivityPage() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [summary, setSummary] = useState<SoarSummary | null>(null);
  const [proposals, setProposals] = useState<Proposal[] | null>(null);
  const [actions, setActions] = useState<Partial<Record<ActionView, SoarAction[]>>>({});
  const [actionView, setActionView] = useState<ActionView>("open");
  const [actionDecision, setActionDecision] = useState<ActionDecision | null>(null);
  const [asking, setAsking] = useState(false);
  const [alerts, setAlerts] = useState<Partial<Record<AlertView, SoarAlert[]>>>({});
  const [alertView, setAlertView] = useState<AlertView>("open");
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [decision, setDecision] = useState<Decision | null>(null);
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);
  const [decisionError, setDecisionError] = useState<string | null>(null);

  const isAdmin = user?.role === "ADMIN";
  const moving = actions.open?.some(isMoving) ?? false;

  useEffect(() => {
    fetchCurrentUser()
      .then(setUser)
      .catch(() => setUser(getStoredUser()));
  }, []);

  const load = useCallback(async () => {
    try {
      setRefreshing(true);
      const [summaryData, proposalData, openData, closedData, alertData] = await Promise.all([
        getJson<SoarSummary>("/soar/summary"),
        getJson<{ items: Proposal[] }>("/remediation/proposals?status=PROPOSED"),
        getJson<{ items: SoarAction[] }>("/soar/actions?state=open"),
        actionView === "closed" ? getJson<{ items: SoarAction[] }>("/soar/actions?state=closed") : null,
        getJson<{ items: SoarAlert[] }>(`/soar/alerts?state=${alertView}`),
      ]);
      setSummary(summaryData);
      setProposals(proposalData.items);
      setActions((current) => ({ open: openData.items, closed: closedData?.items ?? current.closed }));
      setAlerts((current) => ({ ...current, [alertView]: alertData.items }));
      setError(null);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRefreshing(false);
    }
  }, [actionView, alertView]);
  usePolling(load, moving);

  function changed() {
    window.dispatchEvent(new Event(SOAR_ACTIVITY_CHANGED));
    void load();
  }

  async function repeatDryRun(action: SoarAction) {
    try {
      await sendJson(`/soar/actions/${action.id}/dry-run`, "POST");
      await load();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  function open(next: Decision) {
    setNote("");
    setDecisionError(null);
    setDecision(next);
  }

  async function confirm() {
    if (!decision) return;
    const text = note.trim();

    try {
      setSaving(true);
      setDecisionError(null);
      if (decision.kind === "validate") {
        await sendJson(`/soar/alerts/${decision.alert.id}/validate`, "POST", { note: text || null });
      } else if (decision.kind === "approve") {
        await sendJson(`/remediation/proposals/${decision.proposal.id}/approve`, "POST", {
          approval_comment: text || "Approved from SOAR activity.",
        });
      } else {
        await sendJson(`/remediation/proposals/${decision.proposal.id}/reject`, "POST", {
          rejection_reason: text,
        });
      }
      setDecision(null);
      window.dispatchEvent(new Event(SOAR_ACTIVITY_CHANGED));
      await load();
    } catch (err) {
      setDecisionError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  }

  const requests = actions.open?.filter((action) => action.state === "REQUESTED") ?? null;
  const inForce = actions.open?.filter((action) => action.state !== "REQUESTED") ?? null;
  const visibleActions = actionView === "open" ? inForce : actions.closed ?? null;
  const visibleAlerts = alerts[alertView] ?? null;
  const pipeline = summary?.alert_pipeline;
  const executor = summary?.executor;
  const hasDevices = Boolean(executor);

  return (
    <AppShell>
      <EnterprisePageHeader
        title="SOAR activity"
        description="Requests, actions on the network and platform alerts. Analysts ask and follow; only administrators decide."
        primaryAction={
          hasDevices && (
            <EnterpriseButton tone="primary" onClick={() => setAsking(true)}>
              Request an action
            </EnterpriseButton>
          )
        }
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh SOAR activity"
            onClick={() => void load()}
            disabled={refreshing}
          />
        }
      />

      <div className="space-y-6">
        {error && (
          <EnterpriseErrorState
            title="SOAR activity could not be loaded"
            message={`${error}${summary ? ". The last loaded data remains visible." : ""}`}
            onRetry={load}
          />
        )}
        {pipeline?.status === "SILENT" && (
          <EnterpriseErrorState
            title="Platform alerts are not arriving"
            message={`Prometheus last reported ${relativeTime(pipeline.last_heartbeat_at)}. Until it is back, a full disk or a stopped worker raises no alert here: check that Prometheus and Alertmanager are running.`}
          />
        )}

        {executor && executor.status !== "OK" && (
          <EnterpriseErrorState
            title="The SOAR executor is not running"
            message="Requests are not tried or approved, and the SOC does not follow the actions in force: a switch port stays off after its time. Start the service ai-soc-soar-executor on the SOC host."
          />
        )}
        {summary !== null && summary.device_decisions > 0 && (
          <p
            role="status"
            className={cx(
              "rounded-lg border p-3 text-sm leading-6",
              SOC_TONE_CLASSES.warning.panel,
              SOC_TONE_CLASSES.warning.text
            )}
          >
            {summary.device_decisions === 1 ? "A device shows" : `${summary.device_decisions} devices show`} a key
            that an administrator has to confirm.{" "}
            <Link href="/soar/devices" className={cx("underline", SOC_CONTROL_CLASSES.focus)}>
              Open SOAR devices
            </Link>
          </p>
        )}

        <EnterpriseSection
          title="Approval requests"
          description="An approved action on a device starts at once and ends by itself. Approving any other proposal only records your decision."
        >
          {proposals === null || requests === null ? (
            !error && <EnterpriseSkeleton label="Loading approval requests" />
          ) : proposals.length + requests.length === 0 ? (
            <EnterpriseEmptyState
              title="No request waits for approval"
              description="Requests sent from an incident or a case appear here."
            />
          ) : (
            <ul className="divide-y divide-slate-800">
              {requests.map((action) => (
                <ActionItem
                  key={`action-${action.id}`}
                  action={action}
                  showState={false}
                  buttons={
                    <>
                      {action.dry_run_at && action.approval_obstacle && (
                        <EnterpriseButton size="xs" onClick={() => void repeatDryRun(action)}>
                          Repeat dry run
                        </EnterpriseButton>
                      )}
                      {isAdmin && (
                        <>
                          <EnterpriseButton
                            tone="primary"
                            size="xs"
                            disabled={Boolean(action.approval_obstacle)}
                            title={action.approval_obstacle ?? undefined}
                            onClick={() => setActionDecision({ kind: "approve", action })}
                          >
                            Approve
                          </EnterpriseButton>
                          <EnterpriseButton
                            tone="danger"
                            size="xs"
                            onClick={() => setActionDecision({ kind: "reject", action })}
                          >
                            Reject
                          </EnterpriseButton>
                        </>
                      )}
                    </>
                  }
                />
              ))}
              {proposals.map((proposal) => {
                const source = proposalSource(proposal);
                const target = proposalTarget(proposal);

                return (
                  <Row
                    key={proposal.id}
                    actions={
                      isAdmin && (
                        <>
                          <EnterpriseButton
                            tone="primary"
                            size="xs"
                            onClick={() => open({ kind: "approve", proposal })}
                          >
                            Approve
                          </EnterpriseButton>
                          <EnterpriseButton
                            tone="danger"
                            size="xs"
                            onClick={() => open({ kind: "reject", proposal })}
                          >
                            Reject
                          </EnterpriseButton>
                        </>
                      )
                    }
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-slate-100">{proposal.title}</span>
                      <EnterpriseSeverityBadge value={proposal.risk_level} size="compact">
                        {humanizeLabel(proposal.risk_level)} risk
                      </EnterpriseSeverityBadge>
                    </div>
                    <p className="text-xs leading-5 text-slate-500">
                      {humanizeLabel(proposal.action_type)}
                      {target && (
                        <>
                          {" · "}
                          <span className="font-mono text-slate-300">{target}</span>
                        </>
                      )}
                      {source && (
                        <>
                          {" · "}
                          <Link
                            href={source.href}
                            className={cx("text-cyan-300 hover:underline", SOC_CONTROL_CLASSES.focus)}
                          >
                            {source.label}
                          </Link>
                        </>
                      )}
                      {" · "}
                      {proposal.recommended_by_ai ? "Suggested by the AI, sent by " : "Sent by "}
                      {proposal.created_by_username ?? "an analyst"} {relativeTime(proposal.submitted_at)}
                    </p>
                    {proposal.reason && (
                      <p className="max-w-3xl text-sm leading-6 text-slate-300">{proposal.reason}</p>
                    )}
                  </Row>
                );
              })}
            </ul>
          )}
        </EnterpriseSection>

        {(hasDevices || (inForce !== null && inForce.length > 0)) && (
          <EnterpriseSection
            title="Actions on devices"
            description="What the SOC changed on the network, and when it ends."
          >
            <EnterpriseQuickFilters<ActionView>
              label="Actions shown"
              className="mb-4"
              items={[
                { id: "open", label: "In force", count: inForce?.length ?? null },
                { id: "closed", label: "History" },
              ]}
              value={actionView}
              onChange={setActionView}
            />
            {visibleActions === null ? (
              !error && <EnterpriseSkeleton label="Loading actions" rows={2} />
            ) : visibleActions.length === 0 ? (
              <EnterpriseEmptyState title={actionView === "open" ? "No action is in force" : "No action yet"} />
            ) : (
              <ul className="divide-y divide-slate-800">
                {visibleActions.map((action) => (
                  <ActionItem
                    key={action.id}
                    action={action}
                    buttons={
                      isAdmin &&
                      (["APPROVED", "APPLYING", "ACTIVE"].includes(action.state) ? (
                        <EnterpriseButton size="xs" onClick={() => setActionDecision({ kind: "remove", action })}>
                          End now
                        </EnterpriseButton>
                      ) : (
                        action.state === "ENDING" &&
                        action.problem && (
                          <EnterpriseButton size="xs" onClick={() => setActionDecision({ kind: "close", action })}>
                            Close by hand
                          </EnterpriseButton>
                        )
                      ))
                    }
                  />
                ))}
              </ul>
            )}
          </EnterpriseSection>
        )}

        <EnterpriseSection
          title="Alerts"
          description="Problems of the platform itself. An alert stays here until an administrator validates it, even if it goes away on its own."
        >
          <EnterpriseQuickFilters<AlertView>
            label="Alerts shown"
            className="mb-4"
            items={[
              { id: "open", label: "To validate", count: summary?.pending_alerts ?? null, alert: true },
              { id: "validated", label: "Validated" },
            ]}
            value={alertView}
            onChange={setAlertView}
          />

          {visibleAlerts === null ? (
            !error && <EnterpriseSkeleton label="Loading alerts" />
          ) : visibleAlerts.length === 0 ? (
            <EnterpriseEmptyState
              title={alertView === "open" ? "No alert waits for validation" : "No alert was validated yet"}
              description={
                alertView === "open" && pipeline?.status === "NOT_CONFIGURED"
                  ? "Prometheus and Alertmanager have not reported to this SOC yet, so alerts cannot arrive."
                  : undefined
              }
            />
          ) : (
            <ul className="divide-y divide-slate-800">
              {visibleAlerts.map((alert) => (
                <Row
                  key={alert.id}
                  actions={
                    isAdmin &&
                    !alert.validated_at && (
                      <EnterpriseButton
                        tone="primary"
                        size="xs"
                        onClick={() => open({ kind: "validate", alert })}
                      >
                        Validate
                      </EnterpriseButton>
                    )
                  }
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium text-slate-100">{alertTitle(alert)}</span>
                    <EnterpriseBadge tone={ALERT_TONES[alert.severity]} size="compact">
                      {humanizeLabel(alert.severity)}
                    </EnterpriseBadge>
                    <EnterpriseBadge tone={alert.status === "FIRING" ? "danger" : "success"} size="compact">
                      {alert.status === "FIRING" ? "Active" : "Ended"}
                    </EnterpriseBadge>
                  </div>
                  <p className="text-xs leading-5 text-slate-500">
                    {alert.service && `${alert.service} · `}
                    Started {formatDateTime(alert.last_started_at)}
                    {alert.resolved_at && `, ended ${formatDateTime(alert.resolved_at)}`}
                    {alert.occurrences > 1 &&
                      ` · ${alert.occurrences} times since ${formatDateTime(alert.first_started_at)}`}
                  </p>
                  {alert.description && (
                    <p className="max-w-3xl text-sm leading-6 text-slate-300">{alert.description}</p>
                  )}
                  {alert.validated_at && (
                    <p className="text-xs leading-5 text-slate-400">
                      Validated by {alert.validated_by_username ?? "an administrator"} on{" "}
                      {formatDateTime(alert.validated_at)}
                      {alert.validation_note && `: ${alert.validation_note}`}
                    </p>
                  )}
                </Row>
              ))}
            </ul>
          )}
        </EnterpriseSection>
      </div>

      <DecisionDialog
        decision={decision}
        note={note}
        saving={saving}
        error={decisionError}
        onNoteChange={setNote}
        onConfirm={() => void confirm()}
        onCancel={() => setDecision(null)}
      />
      {actionDecision && (
        <ActionDecisionDialog
          decision={actionDecision}
          onClose={() => setActionDecision(null)}
          onDecided={changed}
        />
      )}
      {asking && <RequestActionDialog onClose={() => setAsking(false)} onRequested={changed} />}
    </AppShell>
  );
}

function DecisionDialog({
  decision,
  note,
  saving,
  error,
  onNoteChange,
  onConfirm,
  onCancel,
}: {
  decision: Decision | null;
  note: string;
  saving: boolean;
  error: string | null;
  onNoteChange: (value: string) => void;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const rejecting = decision?.kind === "reject";
  const proposal = decision && decision.kind !== "validate" ? decision.proposal : null;
  const target = proposal ? proposalTarget(proposal) : null;

  let title = "";
  let subject = "";
  let confirmLabel = "";
  if (decision?.kind === "validate") {
    title = "Validate this alert?";
    subject = alertTitle(decision.alert);
    confirmLabel = "Validate";
  } else if (decision) {
    title = `${rejecting ? "Reject" : "Approve"} request #${decision.proposal.id}?`;
    subject = decision.proposal.title;
    confirmLabel = rejecting ? "Reject" : "Approve";
  }

  return (
    <EnterpriseModal
      open={decision !== null}
      title={title}
      description={subject}
      onClose={onCancel}
      closeDisabled={saving}
      actions={
        <>
          <EnterpriseButton onClick={onCancel} disabled={saving}>
            Cancel
          </EnterpriseButton>
          <EnterpriseButton
            onClick={onConfirm}
            disabled={saving || (rejecting && !note.trim())}
            tone={rejecting ? "danger" : "primary"}
          >
            {saving ? "Saving..." : confirmLabel}
          </EnterpriseButton>
        </>
      }
    >
      <div className="space-y-4 py-1">
        {decision?.kind === "validate" && (
          <p className="text-sm leading-6 text-slate-300">
            {decision.alert.status === "FIRING"
              ? "The problem is still there: validating records that you have seen it and are dealing with it. If it ends and comes back, a new alert opens."
              : "The problem has ended. Validating records that you have seen it."}
          </p>
        )}
        {proposal && (
          <EnterpriseFactList
            facts={[
              { label: "Action", value: humanizeLabel(proposal.action_type) },
              ...(target ? [{ label: "Target", value: target, mono: true }] : []),
              { label: "Risk", value: humanizeLabel(proposal.risk_level) },
              { label: "Reason", value: proposal.reason || "-" },
              ...(proposal.expected_impact
                ? [{ label: "Expected impact", value: proposal.expected_impact }]
                : []),
            ]}
          />
        )}
        <EnterpriseField
          label={rejecting ? "Reason" : "Note"}
          hint={rejecting ? "Required. The analyst reads it in the request." : "Optional. It is saved with your decision."}
        >
          <textarea
            rows={3}
            maxLength={1000}
            value={note}
            onChange={(event) => onNoteChange(event.target.value)}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>
        {error && <EnterpriseErrorState title="Your decision was not saved" message={error} />}
      </div>
    </EnterpriseModal>
  );
}
