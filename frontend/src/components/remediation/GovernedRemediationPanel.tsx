"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { ChevronDown, ExternalLink, Plus, RefreshCw } from "lucide-react";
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
  EnterpriseQuickFilters,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { authFetch, type AuthUser } from "@/lib/auth";
import { formatDateTime, humanizeLabel, relativeTime } from "@/lib/format";
import {
  SOC_CONTROL_CLASSES,
  SOC_TONE_CLASSES,
  cx,
  severityTextClasses,
  type SocTone,
} from "@/lib/semantic-styles";

type ActionCatalogItem = {
  action_type: string;
  display_name: string;
  risk_level: string;
  execution_mode: string;
  connector_key: string;
  execution_supported_in_step13: boolean;
  requires_admin_approval: boolean;
};

type PlaybookTemplate = {
  playbook_key: string;
  display_name: string;
  description: string;
  risk_level: string;
  recommended_actions: string[];
  checklist_items: string[];
};

export type GovernedRemediationRecommendation = {
  title: string;
  description?: string | null;
  action_type?: string | null;
  risk_level?: string | null;
  reason?: string | null;
};

type RemediationProposal = {
  id: number;
  title: string;
  description: string | null;
  action_type: string;
  status: string;
  risk_level: string;
  execution_mode: string;
  connector_key: string;
  source_type: string | null;
  incident_id: number | null;
  case_id: number | null;
  reason: string | null;
  business_justification: string | null;
  expected_impact: string | null;
  required_approval_role: string | null;
  converted_target_type: string | null;
  converted_target_id: string | null;
  payload_json: Record<string, unknown>;
  safe_summary: string | null;
  allowed_transitions: string[];
  created_at: string | null;
  updated_at: string | null;
};

type ProposalResponse = {
  items: RemediationProposal[];
};

type Props = {
  scope: "incident" | "case";
  incidentId?: number;
  caseId?: number;
  currentUser: AuthUser | null;
  canOperate: boolean;
  aiRecommendations?: GovernedRemediationRecommendation[];
  onChanged?: () => void;
};

type ProposalDraft = {
  action_type: string;
  title: string;
  description: string;
  risk_level: string;
  reason: string;
  business_justification: string;
  expected_impact: string;
  payload_json: string;
};

const DEFAULT_DRAFT: ProposalDraft = {
  action_type: "CREATE_CASE_ACTION",
  title: "",
  description: "",
  risk_level: "LOW",
  reason: "",
  business_justification: "",
  expected_impact: "",
  payload_json: "{}",
};

type NewProposalSource = "ai" | "playbook" | "manual";

const NEW_PROPOSAL_SOURCES: readonly { id: NewProposalSource; label: string }[] = [
  { id: "ai", label: "From the AI" },
  { id: "playbook", label: "From a playbook" },
  { id: "manual", label: "By hand" },
];

function proposalTone(status: string): SocTone {
  const value = status.toUpperCase();
  if (value === "APPROVED" || value === "CONVERTED") return "success";
  if (value === "PROPOSED") return "primary";
  return "neutral";
}

function proposalStatusLabel(proposal: RemediationProposal) {
  if (proposal.status !== "PROPOSED") return humanizeLabel(proposal.status);
  return proposal.required_approval_role === "ADMIN" ? "Waiting for an admin" : "Waiting for approval";
}

function parsePayload(value: string) {
  const trimmed = value.trim();
  if (!trimmed) return {};
  const parsed = JSON.parse(trimmed);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("The technical details must be a JSON object.");
  }
  return parsed as Record<string, unknown>;
}

function linkedObjectHref(proposal: RemediationProposal) {
  if (!proposal.converted_target_type || !proposal.converted_target_id) return null;
  if (proposal.converted_target_type === "case_action" && proposal.case_id) return `/cases/${proposal.case_id}`;
  if (proposal.converted_target_type === "incident_note" && proposal.incident_id) return `/incidents/${proposal.incident_id}`;
  if (proposal.converted_target_type === "detection_lifecycle_item") return "/settings/detection-control#changes";
  if (proposal.converted_target_type === "service_operations_link") return "/settings/detection-control#service-operations";
  return null;
}

export default function GovernedRemediationPanel(props: Props) {
  const targetKey =
    props.scope === "incident"
      ? `incident:${props.incidentId ?? "missing"}`
      : `case:${props.caseId ?? "missing"}`;

  return <GovernedRemediationPanelContent key={targetKey} {...props} />;
}

function GovernedRemediationPanelContent({
  scope,
  incidentId,
  caseId,
  currentUser,
  canOperate,
  aiRecommendations = [],
  onChanged,
}: Props) {
  const [actions, setActions] = useState<ActionCatalogItem[]>([]);
  const [playbooks, setPlaybooks] = useState<PlaybookTemplate[]>([]);
  const [proposals, setProposals] = useState<RemediationProposal[]>([]);
  const [openId, setOpenId] = useState<number | null>(null);
  const [draft, setDraft] = useState<ProposalDraft>(DEFAULT_DRAFT);
  const [playbookKey, setPlaybookKey] = useState("");
  const [newProposalSource, setNewProposalSource] = useState<NewProposalSource | null>(null);
  const [rejectTarget, setRejectTarget] = useState<RemediationProposal | null>(null);
  const [rejectReason, setRejectReason] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const isAdmin = currentUser?.role === "ADMIN";
  const endpoint = scope === "incident"
    ? `/remediation/incidents/${incidentId}/proposals`
    : `/remediation/cases/${caseId}/proposals`;

  const actionByType = useMemo(() => {
    const mapped: Record<string, ActionCatalogItem> = {};
    for (const item of actions) mapped[item.action_type] = item;
    return mapped;
  }, [actions]);

  const fetchData = useCallback(async () => {
    if ((scope === "incident" && !incidentId) || (scope === "case" && !caseId)) return;

    const [proposalResponse, actionResponse, playbookResponse] = await Promise.all([
      authFetch(endpoint, { cache: "no-store" }),
      authFetch("/remediation/catalog/actions", { cache: "no-store" }),
      authFetch("/remediation/catalog/playbooks", { cache: "no-store" }),
    ]);

    if (!proposalResponse.ok) throw new Error(`Proposal API error ${proposalResponse.status}`);
    if (!actionResponse.ok) throw new Error(`Action catalog API error ${actionResponse.status}`);
    if (!playbookResponse.ok) throw new Error(`Playbook catalog API error ${playbookResponse.status}`);

    const [proposalPayload, actionPayload, playbookPayload] = await Promise.all([
      proposalResponse.json() as Promise<ProposalResponse>,
      actionResponse.json() as Promise<{ items: ActionCatalogItem[] }>,
      playbookResponse.json() as Promise<{ items: PlaybookTemplate[] }>,
    ]);

    return {
      proposalPayload,
      actionPayload,
      playbookPayload,
    };
  }, [caseId, endpoint, incidentId, scope]);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await fetchData();
      if (!result) return;

      setProposals(result.proposalPayload.items || []);
      setActions(result.actionPayload.items || []);
      setPlaybooks(result.playbookPayload.items || []);
      setPlaybookKey(
        (current) => current || result.playbookPayload.items?.[0]?.playbook_key || ""
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load governed remediation.");
    } finally {
      setLoading(false);
    }
  }, [fetchData]);

  useEffect(() => {
    let active = true;

    fetchData()
      .then((result) => {
        if (!active || !result) return;

        setProposals(result.proposalPayload.items || []);
        setActions(result.actionPayload.items || []);
        setPlaybooks(result.playbookPayload.items || []);
        setPlaybookKey(result.playbookPayload.items?.[0]?.playbook_key || "");
      })
      .catch((err) => {
        if (active) {
          setError(err instanceof Error ? err.message : "Unable to load governed remediation.");
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, [fetchData]);

  async function mutate(path: string, body: Record<string, unknown>, successMessage: string) {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const response = await authFetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(String(payload?.detail ?? `API error ${response.status}`));
      }
      setNotice(successMessage);
      await load();
      onChanged?.();
      return true;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to update proposal.");
      return false;
    } finally {
      setSaving(false);
    }
  }

  async function handleCreateManual() {
    if (!canOperate) return;
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const response = await authFetch("/remediation/proposals", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          incident_id: incidentId,
          case_id: caseId,
          action_type: draft.action_type,
          title: draft.title,
          description: draft.description,
          risk_level: draft.risk_level,
          reason: draft.reason,
          business_justification: draft.business_justification,
          expected_impact: draft.expected_impact,
          payload_json: parsePayload(draft.payload_json),
        }),
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(String(payload?.detail ?? `API error ${response.status}`));
      setDraft(DEFAULT_DRAFT);
      setNewProposalSource(null);
      setNotice("Remediation proposal created.");
      await load();
      onChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to create proposal.");
    } finally {
      setSaving(false);
    }
  }

  async function handleCreateFromRecommendation(recommendation: GovernedRemediationRecommendation) {
    if (!canOperate) return;
    const created = await mutate(
      "/remediation/proposals/from-ai-recommendation",
      {
        incident_id: incidentId,
        case_id: caseId,
        recommendation,
        reason: recommendation.reason || "Analyst selected AI recommendation for governed proposal review.",
      },
      "Draft created from the AI recommendation.",
    );
    if (created) setNewProposalSource(null);
  }

  async function handleCreateFromPlaybook() {
    if (!canOperate || !playbookKey) return;
    const created = await mutate(
      "/remediation/proposals/from-playbook",
      {
        incident_id: incidentId,
        case_id: caseId,
        playbook_key: playbookKey,
        reason: "Create governed proposal from selected playbook template.",
      },
      "Draft created from the playbook.",
    );
    if (created) setNewProposalSource(null);
  }

  function updateDraft(changes: Partial<ProposalDraft>) {
    setDraft((current) => ({ ...current, ...changes }));
  }

  function canConvert(proposal: RemediationProposal) {
    if (!canOperate) return false;
    if (proposal.status === "APPROVED") return isAdmin || proposal.required_approval_role !== "ADMIN";
    return proposal.status === "DRAFT" && proposal.risk_level === "LOW";
  }

  const visibleRecommendations = aiRecommendations
    .filter((item) => item.title?.trim())
    .slice(0, 4);

  function openNewProposal() {
    setError(null);
    setNotice(null);
    setNewProposalSource(visibleRecommendations.length > 0 ? "ai" : "playbook");
  }

  async function submitNewProposal() {
    if (newProposalSource === "manual") return handleCreateManual();
    if (newProposalSource === "playbook") return handleCreateFromPlaybook();
  }

  async function confirmRejection() {
    if (!rejectTarget || !rejectReason.trim()) return;
    const rejected = await mutate(
      `/remediation/proposals/${rejectTarget.id}/reject`,
      { rejection_reason: rejectReason.trim() },
      "Proposal rejected."
    );
    if (rejected) setRejectTarget(null);
  }

  const dialogOpen = newProposalSource !== null || rejectTarget !== null;
  const selectedPlaybook = playbooks.find((item) => item.playbook_key === playbookKey);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-2xl text-sm leading-6 text-slate-400">
          Proposals are reviewed, approved and tracked here. Approving one does not change a firewall, an
          endpoint or a service.
        </p>
        <div className="flex items-center gap-2">
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", loading && "animate-spin")} />}
            label="Refresh proposals"
            onClick={() => void load()}
            disabled={loading || saving}
          />
          {canOperate && (
            <EnterpriseButton
              onClick={openNewProposal}
              size="xs"
              icon={<Plus aria-hidden="true" className="h-3.5 w-3.5" />}
              disabled={saving}
            >
              New proposal
            </EnterpriseButton>
          )}
        </div>
      </div>

      {error && !dialogOpen && (
        <EnterpriseErrorState title="Remediation request failed" message={error} />
      )}
      {notice && (
        <p
          role="status"
          className={cx(
            "rounded-lg border p-3 text-sm",
            SOC_TONE_CLASSES.success.panel,
            SOC_TONE_CLASSES.success.text
          )}
        >
          {notice}
        </p>
      )}

      {loading ? (
        <EnterpriseSkeleton label="Loading proposals" rows={3} />
      ) : proposals.length === 0 ? (
        <EnterpriseEmptyState
          title={`No proposals for this ${scope}`}
          description={
            canOperate
              ? "Start one from a playbook, from the AI recommendations or by hand."
              : "An analyst can propose a remediation here."
          }
        />
      ) : (
        <ul className="divide-y divide-slate-800 rounded-lg border border-slate-800">
          {proposals.map((proposal) => {
            const open = openId === proposal.id;
            const detailsId = `remediation-proposal-${proposal.id}`;

            return (
              <li key={proposal.id}>
                <button
                  type="button"
                  onClick={() => setOpenId(open ? null : proposal.id)}
                  aria-expanded={open}
                  aria-controls={detailsId}
                  className={cx(
                    "grid w-full grid-cols-[minmax(0,1fr)_auto] items-start gap-3 px-4 py-3 text-left transition hover:bg-slate-800/40",
                    SOC_CONTROL_CLASSES.focus
                  )}
                >
                  <span className="min-w-0">
                    <span className="block text-sm font-medium text-slate-100">{proposal.title}</span>
                    <span className="mt-0.5 block text-xs leading-5 text-slate-500">
                      #{proposal.id} ·{" "}
                      {actionByType[proposal.action_type]?.display_name ?? humanizeLabel(proposal.action_type)} ·{" "}
                      <span className={proposal.risk_level.toUpperCase() === "LOW" ? undefined : severityTextClasses(proposal.risk_level)}>
                        {humanizeLabel(proposal.risk_level)} risk
                      </span>{" "}
                      · updated {relativeTime(proposal.updated_at) || "-"}
                    </span>
                  </span>
                  <span className="flex items-center gap-2">
                    <EnterpriseBadge tone={proposalTone(proposal.status)} size="compact">
                      {proposalStatusLabel(proposal)}
                    </EnterpriseBadge>
                    <ChevronDown
                      aria-hidden="true"
                      className={cx("h-4 w-4 text-slate-500 transition-transform", open && "rotate-180")}
                    />
                  </span>
                </button>
                {open && (
                  <div id={detailsId} className="border-t border-slate-800 px-4 py-4">
                    <ProposalDetails
                      proposal={proposal}
                      canSubmit={canOperate && proposal.status === "DRAFT"}
                      canReview={isAdmin && proposal.status === "PROPOSED"}
                      canConvert={canConvert(proposal)}
                      saving={saving}
                      onSubmit={() =>
                        void mutate(
                          `/remediation/proposals/${proposal.id}/submit`,
                          { comment: "Submitted from UI." },
                          "Proposal submitted."
                        )
                      }
                      onApprove={() =>
                        void mutate(
                          `/remediation/proposals/${proposal.id}/approve`,
                          { approval_comment: "Approved from Governed Remediation UI." },
                          "Proposal approved."
                        )
                      }
                      onReject={() => {
                        setError(null);
                        setRejectReason("");
                        setRejectTarget(proposal);
                      }}
                      onConvert={() =>
                        void mutate(
                          `/remediation/proposals/${proposal.id}/convert`,
                          { comment: "Converted from Governed Remediation UI." },
                          "Proposal converted."
                        )
                      }
                    />
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}

      <EnterpriseModal
        open={newProposalSource !== null}
        title="New remediation proposal"
        description="It is saved as a draft. Nothing is executed."
        onClose={() => setNewProposalSource(null)}
        closeDisabled={saving}
        className="!w-[min(42rem,calc(100vw-2rem))]"
        actions={
          <>
            <EnterpriseButton onClick={() => setNewProposalSource(null)} disabled={saving}>
              Cancel
            </EnterpriseButton>
            {newProposalSource !== "ai" && (
              <EnterpriseButton
                onClick={() => void submitNewProposal()}
                disabled={saving || (newProposalSource === "playbook" && !playbookKey)}
                tone="primary"
              >
                {saving ? "Saving..." : "Create draft"}
              </EnterpriseButton>
            )}
          </>
        }
      >
        <div className="space-y-4 py-1">
          <EnterpriseQuickFilters
            label="Start from"
            items={NEW_PROPOSAL_SOURCES}
            value={newProposalSource}
            onChange={setNewProposalSource}
          />

          {error && <EnterpriseErrorState title="The proposal was not created" message={error} />}

          {newProposalSource === "playbook" && (
            <>
              <EnterpriseField label="Playbook" hint={selectedPlaybook?.description}>
                <select
                  value={playbookKey}
                  onChange={(event) => setPlaybookKey(event.target.value)}
                  className={ENTERPRISE_FIELD_CLASS}
                >
                  {playbooks.map((playbook) => (
                    <option key={playbook.playbook_key} value={playbook.playbook_key}>
                      {playbook.display_name}
                    </option>
                  ))}
                </select>
              </EnterpriseField>
              {selectedPlaybook && selectedPlaybook.checklist_items.length > 0 && (
                <ul className="list-disc space-y-1 pl-5 text-sm leading-6 text-slate-400">
                  {selectedPlaybook.checklist_items.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              )}
            </>
          )}

          {newProposalSource === "ai" &&
            (visibleRecommendations.length === 0 ? (
              <p className="text-sm leading-6 text-slate-400">
                The AI has not produced a structured recommendation for this {scope} yet.
              </p>
            ) : (
              <ul className="divide-y divide-slate-800 rounded-lg border border-slate-800">
                {visibleRecommendations.map((recommendation, index) => (
                  <li
                    key={`${recommendation.title}-${index}`}
                    className="flex items-start justify-between gap-4 px-4 py-3"
                  >
                    <div className="min-w-0">
                      <div className="text-sm font-medium text-slate-100">{recommendation.title}</div>
                      {(recommendation.description || recommendation.reason) && (
                        <p className="mt-0.5 text-xs leading-5 text-slate-500">
                          {recommendation.description || recommendation.reason}
                        </p>
                      )}
                    </div>
                    <EnterpriseButton
                      onClick={() => void handleCreateFromRecommendation(recommendation)}
                      disabled={saving}
                      size="xs"
                      ariaLabel={`Create a draft from ${recommendation.title}`}
                    >
                      Create draft
                    </EnterpriseButton>
                  </li>
                ))}
              </ul>
            ))}

          {newProposalSource === "manual" && (
            <div className="grid gap-4 sm:grid-cols-2">
              <EnterpriseField label="Title" className="sm:col-span-2">
                <input
                  value={draft.title}
                  onChange={(event) => updateDraft({ title: event.target.value })}
                  className={ENTERPRISE_FIELD_CLASS}
                />
              </EnterpriseField>
              <EnterpriseField label="Action">
                <select
                  value={draft.action_type}
                  onChange={(event) => updateDraft({ action_type: event.target.value })}
                  className={ENTERPRISE_FIELD_CLASS}
                >
                  {actions.map((action) => (
                    <option key={action.action_type} value={action.action_type}>
                      {action.display_name}
                    </option>
                  ))}
                </select>
              </EnterpriseField>
              <EnterpriseField label="Risk">
                <select
                  value={draft.risk_level}
                  onChange={(event) => updateDraft({ risk_level: event.target.value })}
                  className={ENTERPRISE_FIELD_CLASS}
                >
                  <option value="LOW">Low</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="HIGH">High</option>
                </select>
              </EnterpriseField>
              <EnterpriseField label="What to do" className="sm:col-span-2">
                <textarea
                  rows={3}
                  value={draft.description}
                  onChange={(event) => updateDraft({ description: event.target.value })}
                  className={ENTERPRISE_FIELD_CLASS}
                />
              </EnterpriseField>
              <EnterpriseField label="Reason">
                <textarea
                  rows={3}
                  value={draft.reason}
                  onChange={(event) => updateDraft({ reason: event.target.value })}
                  className={ENTERPRISE_FIELD_CLASS}
                />
              </EnterpriseField>
              <EnterpriseField label="Business justification">
                <textarea
                  rows={3}
                  value={draft.business_justification}
                  onChange={(event) => updateDraft({ business_justification: event.target.value })}
                  className={ENTERPRISE_FIELD_CLASS}
                />
              </EnterpriseField>
              <details className="sm:col-span-2">
                <summary
                  className={cx(
                    "cursor-pointer rounded-sm text-sm text-slate-400 hover:text-slate-200",
                    SOC_CONTROL_CLASSES.focus
                  )}
                >
                  Technical details (JSON)
                </summary>
                <textarea
                  aria-label="Technical details as a JSON object"
                  rows={4}
                  value={draft.payload_json}
                  onChange={(event) => updateDraft({ payload_json: event.target.value })}
                  className={cx(ENTERPRISE_FIELD_CLASS, "mt-2 font-mono text-[13px]")}
                />
              </details>
            </div>
          )}
        </div>
      </EnterpriseModal>

      <EnterpriseModal
        open={rejectTarget !== null}
        title={rejectTarget ? `Reject proposal #${rejectTarget.id}?` : "Reject proposal?"}
        description={rejectTarget?.title}
        onClose={() => setRejectTarget(null)}
        closeDisabled={saving}
        actions={
          <>
            <EnterpriseButton onClick={() => setRejectTarget(null)} disabled={saving}>
              Cancel
            </EnterpriseButton>
            <EnterpriseButton
              onClick={() => void confirmRejection()}
              disabled={saving || !rejectReason.trim()}
              tone="danger"
            >
              Reject
            </EnterpriseButton>
          </>
        }
      >
        <div className="space-y-4 py-1">
          <EnterpriseField label="Reason" hint="Required. It is saved with the proposal.">
            <textarea
              rows={3}
              value={rejectReason}
              onChange={(event) => setRejectReason(event.target.value)}
              className={ENTERPRISE_FIELD_CLASS}
            />
          </EnterpriseField>
          {error && <EnterpriseErrorState title="The proposal was not rejected" message={error} />}
        </div>
      </EnterpriseModal>
    </div>
  );
}

function ProposalDetails({
  proposal,
  canSubmit,
  canReview,
  canConvert,
  saving,
  onSubmit,
  onApprove,
  onReject,
  onConvert,
}: {
  proposal: RemediationProposal;
  canSubmit: boolean;
  canReview: boolean;
  canConvert: boolean;
  saving: boolean;
  onSubmit: () => void;
  onApprove: () => void;
  onReject: () => void;
  onConvert: () => void;
}) {
  const linkedHref = linkedObjectHref(proposal);
  const trackedOnly =
    proposal.risk_level === "HIGH" ||
    proposal.execution_mode === "PROPOSAL_ONLY" ||
    proposal.execution_mode === "DISABLED";

  return (
    <div className="space-y-4">
      {(proposal.description || proposal.safe_summary) && (
        <p className="text-sm leading-6 text-slate-300">{proposal.description || proposal.safe_summary}</p>
      )}

      <EnterpriseFactList
        facts={[
          { label: "Reason", value: proposal.reason || "-" },
          ...(proposal.business_justification
            ? [{ label: "Justification", value: proposal.business_justification }]
            : []),
          ...(proposal.expected_impact ? [{ label: "Expected impact", value: proposal.expected_impact }] : []),
          {
            label: "Approval",
            value: proposal.required_approval_role
              ? `By ${humanizeLabel(proposal.required_approval_role).toLowerCase()}`
              : "Not required",
          },
          { label: "Execution", value: trackedOnly ? "Manual: the SOC only tracks it" : humanizeLabel(proposal.execution_mode) },
          { label: "Connector", value: humanizeLabel(proposal.connector_key) },
          { label: "Updated", value: formatDateTime(proposal.updated_at) },
        ]}
      />

      <details>
        <summary
          className={cx(
            "cursor-pointer rounded-sm text-sm text-slate-400 hover:text-slate-200",
            SOC_CONTROL_CLASSES.focus
          )}
        >
          Technical details
        </summary>
        <pre className="mt-2 max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs leading-5 text-slate-400">
          {JSON.stringify(proposal.payload_json || {}, null, 2)}
        </pre>
      </details>

      {(canSubmit || canReview || canConvert || linkedHref) && (
        <div className="flex flex-wrap gap-2">
          {canSubmit && (
            <EnterpriseButton onClick={onSubmit} disabled={saving} tone="primary" size="xs">
              Submit for approval
            </EnterpriseButton>
          )}
          {canReview && (
            <>
              <EnterpriseButton onClick={onApprove} disabled={saving} tone="primary" size="xs">
                Approve
              </EnterpriseButton>
              <EnterpriseButton onClick={onReject} disabled={saving} tone="danger" size="xs">
                Reject
              </EnterpriseButton>
            </>
          )}
          {canConvert && (
            <EnterpriseButton
              onClick={onConvert}
              disabled={saving}
              size="xs"
              title="Creates the case action, note or draft described by this proposal."
            >
              Convert to a work item
            </EnterpriseButton>
          )}
          {linkedHref && (
            <EnterpriseButton
              href={linkedHref}
              size="xs"
              icon={<ExternalLink aria-hidden="true" className="h-3.5 w-3.5" />}
            >
              Open linked item
            </EnterpriseButton>
          )}
        </div>
      )}
    </div>
  );
}
