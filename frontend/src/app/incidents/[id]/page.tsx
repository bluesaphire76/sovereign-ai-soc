"use client";

import { downloadBackendFile } from "@/lib/download";
import { authFetch, fetchCurrentUser, getStoredUser, type AuthUser } from "@/lib/auth";

import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import AppShell from "@/components/AppShell";
import IncidentRiskScore from "@/components/incidents/IncidentRiskScore";
import {
  EnterpriseBadge,
  EnterpriseBreadcrumbs,
  EnterpriseButton,
  EnterpriseErrorState,
  EnterpriseIconButton,
  EnterprisePageHeader,
  EnterprisePanel,
  EnterpriseSection,
  EnterpriseSkeleton,
  EnterpriseStatusBadge,
  EnterpriseTabPanel,
  EnterpriseTabs,
  type EnterpriseTabItem,
} from "@/components/enterprise";
import { ENTERPRISE_BUTTON_TONE_CLASSES } from "@/components/enterprise/EnterpriseButton";
import {
  findAiSection,
  firstSentence,
  parseAiAnalysisSections,
  sectionText,
  type AiAnalysisSection,
} from "@/lib/ai-analysis";
import {
  SOC_CONTROL_CLASSES,
  SOC_TONE_CLASSES,
  cx,
  riskScoreTone,
  type SocTone,
} from "@/lib/semantic-styles";
import ContextualAssistantPanel from "../../../components/assistant/ContextualAssistantPanel";
import IncidentTimeline, { IncidentKeyEvents } from "../../../components/incidents/IncidentTimeline";
import InvestigationGraph from "../../../components/investigation-graph/InvestigationGraph";
import GovernedRemediationPanel, {
  type GovernedRemediationRecommendation,
} from "../../../components/remediation/GovernedRemediationPanel";
import RecommendedPlaybooksPanel, {
  type AiGenerationStatus,
  type RecommendedPlaybooksResponse,
} from "../../../components/semantic-memory/RecommendedPlaybooksPanel";
import {
  Brain,
  ChevronDown,
  FileDown,
  FileText,
  MessageSquare,
  Network,
  Globe2,
  RefreshCw,
  Server,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

type IncidentDetail = {
  id: number;
  status: string | null;
  wazuh_doc_id: string | null;
  timestamp: string | null;
  timestamp_local?: string | null;
  timezone?: string | null;
  agent: string | null;
  rule: string | null;
  level: number | null;
  mitre: string | null;
  risk_score: number | null;
  ai_analysis: string | null;
  correlated: boolean | null;
  correlation_score: number | null;
  correlation_summary: string | null;
  raw_alert: string | null;
  attack_chain: string | null;
  correlation_type: string | null;
  escalation_reason: string | null;
  recommended_priority: string | null;
};

type RemediationActionPreview = {
  action_id?: string | null;
  action_type?: string | null;
  title?: string | null;
  description?: string | null;
  approval_requirement?: string | null;
  execution_supported?: boolean | null;
  command_preview?: string | null;
  risk?: {
    level?: string | null;
    score?: number | null;
    rationale?: string | null;
  } | null;
};

type RemediationRecommendedActionPreview = {
  action_type?: string | null;
  title?: string | null;
  description?: string | null;
  approval_requirement?: string | null;
  risk_level?: string | null;
  rollback_possible?: boolean | null;
  evidence_basis?: string[] | null;
};

type AIGovernancePreview = {
  status?: string | null;
  confidence_score?: number | null;
  evidence_coverage?: string | null;
  human_review_required?: boolean | null;
  unsupported_claims?: string[] | null;
  assumptions?: string[] | null;
  limitations?: string[] | null;
  policy_warnings?: string[] | null;
  safety_labels?: string[] | null;
};

type RemediationPlanPreview = {
  incident_id?: number;
  generated_at?: string;
  source?: string;
  remediation_source?: string | null;
  retry_attempted?: boolean;
  error_type?: string | null;
  model_timeout_seconds?: number;
  model_profile?: string | null;
  model?: string | null;
  model_task?: string | null;
  execution_supported?: boolean;
  notes?: string[];
  plan: {
    executive_summary?: string;
    remediation_objective?: string;
    recommended_actions?: RemediationRecommendedActionPreview[];
    containment_strategy?: Array<{
      title?: string | null;
      priority?: string | null;
      description?: string | null;
      requires_approval?: boolean | null;
      business_risk?: string | null;
      operational_precautions?: string | null;
    }>;
    investigation_validation_steps?: Array<{
      title?: string | null;
      reason?: string | null;
      expected_signal?: string | null;
    }>;
    rollback_considerations?: string[];
    business_impact_considerations?: string[];
    approval_requirements?: string[];
    limitations?: string[];
    plan_id?: string;
    incident_id?: number;
    summary?: string;
    rationale?: string;
    approval_required?: boolean;
    execution_supported?: boolean;
    actions?: RemediationActionPreview[];
  };
  validation?: {
    valid: boolean;
    issues: string[];
    warnings: string[];
  };
  governance?: AIGovernancePreview | null;
};

type RemediationDryRunPreview = {
  incident_id: number;
  generated_at?: string;
  source: string;
  remediation_source?: string | null;
  execution_supported: boolean;
  state_mutated: boolean;
  human_approval_required: boolean;
  summary: string;
  status: string;
  findings: Array<{
    title: string;
    description: string;
    severity?: string | null;
    status: string;
    recommendation?: string | null;
  }>;
  approval_gates: Array<{
    action_id: string;
    action_title: string;
    approval_requirement: string;
    current_state: string;
    reason: string;
  }>;
  rollback_readiness: {
    status: string;
    blockers: string[];
    limitations: string[];
  };
  next_safe_steps: string[];
};

type RemediationRollbackReadinessPreview = {
  incident_id: number;
  generated_at?: string;
  source: string;
  remediation_source?: string | null;
  execution_supported: boolean;
  rollback_execution_supported: boolean;
  human_approval_required: boolean;
  overall_status: string;
  summary: string;
  actions: Array<{
    action_id: string;
    action_type: string;
    title: string;
    rollback_available: boolean;
    rollback_status: string;
    rollback_risk: string;
    approval_required: boolean;
    preconditions: string[];
    rollback_steps: string[];
    validation_steps: string[];
    limitations: string[];
  }>;
  blockers: string[];
  warnings: string[];
  notes: string[];
};

type RemediationAuditTrailPreview = {
  incident_id: number;
  generated_at?: string;
  source: string;
  remediation_source?: string | null;
  execution_supported: boolean;
  records: Array<{
    event_id: string;
    event_type: string;
    timestamp: string;
    actor: string;
    actor_role: string;
    summary: string;
    decision?: string | null;
    policy_status: string;
    evidence_refs: string[];
    rationale: string;
    metadata?: Record<string, unknown>;
  }>;
  summary: {
    plan_generated: boolean;
    approval_required: boolean;
    dry_run_completed: boolean;
    rollback_readiness_checked: boolean;
    execution_attempted: boolean;
    execution_blocked: boolean;
  };
  notes: string[];
};

type RemediationReplayPreview = {
  incident_id: number;
  generated_at?: string;
  source: string;
  remediation_source?: string | null;
  execution_supported: boolean;
  state_mutated: boolean;
  replay_mode: string;
  summary: string;
  timeline: Array<{
    step: number;
    phase: string;
    status: string;
    title: string;
    description: string;
    evidence: string[];
    policy_notes: string[];
  }>;
  proposed_actions: Array<{
    action_id?: string | null;
    action_type: string;
    title: string;
    approval_required: boolean;
    dry_run_status: string;
    rollback_status: string;
    governance_status: string;
    controlled_execution_supported?: boolean | null;
    controlled_action_type?: string | null;
    execution_label?: string | null;
    unsupported_reason?: string | null;
    policy_gate_status?: string | null;
  }>;
  blockers: string[];
  warnings: string[];
  human_decision_required: boolean;
  final_recommendation: string;
  notes: string[];
};

type ControlledSoarExecutionResult = {
  incident_id: number;
  action_id: string;
  action_type: string;
  source: string;
  execution_supported: boolean;
  external_system_mutated: boolean;
  target_system_mutated: boolean;
  product_workflow_mutated?: boolean;
  status: string;
  summary: string;
  policy_checks: Array<{
    check: string;
    status: string;
    detail: string;
  }>;
  created_records: Array<{
    record_type: string;
    record_id: string;
  }>;
  audit: {
    before_event_id?: string | null;
    after_event_id?: string | null;
  };
  notes: string[];
};

type AuditEvent = {
  id: number;
  incident_id: number;
  event_type: string;
  old_value: string | null;
  new_value: string | null;
  comment: string | null;
  created_by: string | null;
  created_at: string | null;
};

type IncidentNote = {
  id: number;
  incident_id: number;
  note: string;
  created_by: string | null;
  created_at: string | null;
};

type NetworkEvidenceItem = {
  id: number;
  source: string | null;
  event_type: string;
  event_timestamp: string | null;
  src_ip: string | null;
  src_port: number | null;
  dest_ip: string | null;
  dest_port: number | null;
  proto: string | null;
  app_proto: string | null;
  hostname: string | null;
  url: string | null;
  http_method: string | null;
  http_user_agent: string | null;
  tls_sni: string | null;
  alert_signature: string | null;
  alert_category: string | null;
  alert_severity: number | null;
  created_at: string | null;
};

type IncidentNetworkEvidence = {
  incident_id: number;
  incident_timestamp: string | null;
  correlation_window_minutes: number;
  matched_ips: string[];
  matched_hostnames: string[];
  summary: {
    total: number;
    alert: number;
    dns: number;
    http: number;
    tls: number;
    flow: number;
  };
  items: NetworkEvidenceItem[];
};

type DnsEvidenceItem = {
  id: number;
  source: string | null;
  raw_event_id: number | null;
  source_event_id: string | null;
  event_timestamp: string | null;
  agent_name: string | null;
  agent_ip: string | null;
  client_ip: string | null;
  resolver_ip: string | null;
  query_name: string | null;
  query_type: string | null;
  query_status: string | null;
  collector: string | null;
  raw_line: string | null;
  created_at: string | null;
};

type IncidentDnsEvidence = {
  incident_id: number;
  source: string;
  available: boolean;
  reason: string;
  window_minutes: number;
  matched_agents: string[];
  matched_client_ips: string[];
  summary: {
    total: number;
    unique_domains: number;
    query_types: Array<{ query_type: string | null; count: number }>;
  };
  items: DnsEvidenceItem[];
};

type CorrelationSummary = {
  agent?: string | null;
  window_minutes?: number | null;
  related_events?: number | null;
  current_incident_id?: number | null;
  base_score?: number | null;
  pattern_score?: number | null;
  volume_score?: number | null;
  chain_bonus?: number | null;
  final_correlation_score?: number | null;
  recommended_priority?: string | null;
  matched_patterns?: Record<
    string,
    {
      keywords?: string[];
      weight?: number;
    }
  >;
  matched_attack_chains?: Array<{
    name?: string;
    correlation_type?: string;
    priority?: string;
    reason?: string;
    score_bonus?: number;
  }>;
  related_event_details?: Array<{
    id?: number;
    timestamp?: string | null;
    agent?: string | null;
    rule?: string | null;
    level?: number | null;
    risk_score?: number | null;
    status?: string | null;
    correlation_score?: number | null;
  }>;
};

type CorrelationTimelineEvent = {
  id?: number;
  timestamp?: string | null;
  agent?: string | null;
  rule?: string | null;
  level?: number | null;
  risk_score?: number | null;
  status?: string | null;
  correlation_score?: number | null;
  relationship: "current" | "related";
};

type Tone = SocTone;

type IncidentAiAssessmentInput = {
  ai_analysis: string | null;
  risk_score?: number | null;
  recommended_priority?: string | null;
  status?: string | null;
  correlation_score?: number | null;
  correlation_type?: string | null;
  attack_chain?: string | null;
  escalation_reason?: string | null;
  agent?: string | null;
  rule?: string | null;
};

type ParsedAiSection = {
  title: string;
  lines: string[];
};

type IncidentAiBriefPreview = {
  source?: string | null;
  generated_at?: string | null;
  incident?: Record<string, unknown> | null;
  provider_metadata?: {
    provider_key?: string | null;
    provider_type?: string | null;
    model?: string | null;
    llm_profile?: string | null;
    llm_fallback_used?: boolean | null;
    llm_latency_ms?: number | null;
    used_external_provider?: boolean | null;
    redaction_applied?: boolean | null;
    redaction_mode?: string | null;
  } | null;
  brief?: {
    situation_summary?: string | null;
    risk_rationale?: string | null;
    confidence?: number | null;
    limitations?: string[] | null;
    evidence_used?: Array<{
      label?: string | null;
      type?: string | null;
      summary?: string | null;
      strength?: string | null;
    }> | null;
    evidence_overview?: Array<{
      label?: string | null;
      value?: string | null;
      detail?: string | null;
    }> | null;
    recommended_checks?: Array<{
      title?: string | null;
      reason?: string | null;
      expected_signal?: string | null;
    }> | null;
    recommended_actions?: Array<{
      action?: string | null;
      reason?: string | null;
      approval_required?: boolean | null;
      risk?: string | null;
    }> | null;
    executive_summary?: string | null;
    impact?: string | null;
    likelihood?: string | null;
    human_validation_required?: boolean | null;
    primary_recommendation?: {
      title?: string | null;
      reason?: string | null;
      requires_human_approval?: boolean | null;
    } | null;
    extracted_entities?: {
      users?: string[] | null;
      hosts?: string[] | null;
      ips?: string[] | null;
      accounts?: string[] | null;
    } | null;
  } | null;
};

type HierarchicalAiItem = {
  title: string;
  children: string[];
};

type RemediationPhase = "Validate" | "Contain" | "Remediate" | "Close";

const INCIDENT_STATUSES = [
  "NEW",
  "TRIAGED",
  "INVESTIGATING",
  "CONTAINED",
  "RESOLVED",
  "CLOSED",
  "FALSE_POSITIVE",
  "ESCALATED",
];

const AI_REMEDIATION_HEADINGS = [
  "suggested remediation",
  "suggested remediations",
  "recommended actions",
  "next actions",
];

const AI_SUBSECTION_HEADINGS = [
  "short executive summary",
  "executive summary",
  "recommended checks",
  "recommended check",
  ...AI_REMEDIATION_HEADINGS,
];

function toneForRisk(score: number | null | undefined): Tone {
  return riskScoreTone(score);
}

function toneForDryRunStatus(status: string | null | undefined): Tone {
  const value = (status ?? "").toUpperCase();

  if (value === "READY_FOR_REVIEW") return "success";
  if (value === "MISSING_APPROVAL" || value === "MISSING_EVIDENCE") return "warning";
  if (value === "MISSING_ROLLBACK" || value === "BLOCKED_BY_POLICY") return "danger";
  return "neutral";
}

function toneForRollbackStatus(status: string | null | undefined): Tone {
  const value = (status ?? "").toUpperCase();

  if (value === "READY") return "success";
  if (value === "CONDITIONAL") return "warning";
  if (value === "NOT_READY") return "danger";
  return "neutral";
}

function toneForPolicyStatus(status: string | null | undefined): Tone {
  const value = (status ?? "").toUpperCase();

  if (value === "PASSED") return "success";
  if (value === "WARNING") return "warning";
  if (value === "BLOCKED") return "danger";
  return "neutral";
}

function toneForGovernanceStatus(status: string | null | undefined): Tone {
  const value = (status ?? "").toUpperCase();

  if (value === "PASSED") return "success";
  if (value === "PASSED_WITH_WARNINGS" || value === "REQUIRES_REVIEW") return "warning";
  if (value === "BLOCKED") return "danger";
  return "neutral";
}

function toneForReplayStatus(status: string | null | undefined): Tone {
  const value = (status ?? "").toUpperCase();

  if (value === "PASSED") return "success";
  if (value === "WARNING" || value === "REQUIRES_REVIEW" || value === "NOT_SUPPORTED") return "warning";
  if (value === "BLOCKED") return "danger";
  return "neutral";
}

function toneForEvidenceCoverage(coverage: string | null | undefined): Tone {
  const value = (coverage ?? "").toUpperCase();

  if (value === "HIGH") return "success";
  if (value === "MEDIUM") return "primary";
  if (value === "LOW") return "warning";
  if (value === "NONE") return "danger";
  return "neutral";
}

function toneClasses(tone: Tone) {
  return SOC_TONE_CLASSES[tone];
}

function prettyJson(value: string | null) {
  if (!value) return "";

  try {
    return JSON.stringify(JSON.parse(value), null, 2);
  } catch {
    return value;
  }
}

function parseCorrelationSummary(
  value: string | null | undefined
): CorrelationSummary | null {
  if (!value) return null;

  try {
    const parsed = JSON.parse(value);

    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as CorrelationSummary;
    }

    return null;
  } catch {
    return null;
  }
}

function parseMitreTags(value: string | null | undefined): string[] {
  if (!value) return [];

  const collect = (input: unknown): string[] => {
    if (!input) return [];

    if (Array.isArray(input)) {
      return input.flatMap(collect);
    }

    if (typeof input === "object") {
      return Object.values(input as Record<string, unknown>).flatMap(collect);
    }

    const text = String(input).trim();
    if (!text || text === "[]" || text === "{}") return [];

    try {
      return collect(JSON.parse(text));
    } catch {
      return text.toUpperCase().match(/T\d{4}(?:\.\d{3})?/g) ?? [];
    }
  };

  return Array.from(new Set(collect(value)));
}

function formatCorrelationLabel(value: string | null | undefined) {
  if (!value) return "-";

  return value
    .replaceAll("_", " ")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase()
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

function correlationReason(
  incident: IncidentDetail,
  summary: CorrelationSummary | null,
  matchedAttackChains: NonNullable<CorrelationSummary["matched_attack_chains"]>,
  matchedPatterns: Array<[string, { keywords?: string[]; weight?: number }]>
) {
  if (incident.escalation_reason) return incident.escalation_reason;

  const chainReason = matchedAttackChains.find((chain) => chain.reason)?.reason;
  if (chainReason) return chainReason;

  const pattern = matchedPatterns[0];
  if (pattern) {
    const [name, details] = pattern;
    const keywords = details.keywords?.slice(0, 4).join(", ");

    return `Matched ${formatCorrelationLabel(name)} pattern${
      keywords ? ` using ${keywords}` : ""
    }.`;
  }

  const otherEvents = summary?.related_event_details
    ? summary.related_event_details.filter((event) => event.id !== incident.id).length
    : summary?.related_events ?? 0;
  const windowText = summary?.window_minutes
    ? `the ${summary.window_minutes}-minute correlation window`
    : "the correlation window";

  if (otherEvents > 0) {
    return `${otherEvents} related event(s) on the same host were found in ${windowText}.`;
  }

  const rule = incident.rule ? `"${incident.rule}"` : "A detection rule";
  const level = typeof incident.level === "number" ? ` (Wazuh level ${incident.level})` : "";
  const host = incident.agent ? ` on ${incident.agent}` : "";

  if (summary || incident.correlation_type) {
    return `${rule}${level} fired${host}. No other events were found in ${windowText}, so this incident rests on a single signal.`;
  }

  return `${rule}${level} fired${host}. No structured correlation data is available for this incident.`;
}

function formatTimestamp(value: string | null | undefined) {
  if (!value) return "-";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return value;
  }

  return date.toLocaleString("it-CH", {
    timeZone: "Europe/Zurich",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
    timeZoneName: "short",
  });
}

function shortTimestamp(value: string | null | undefined) {
  return formatTimestamp(value).replace(", ", " · ");
}

async function fetchIncident(id: string): Promise<IncidentDetail> {
  const response = await authFetch(`/incidents/${id}`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}

async function fetchIncidentAudit(id: string): Promise<AuditEvent[]> {
  const response = await authFetch(`/incidents/${id}/audit`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}

async function fetchIncidentNotes(id: string): Promise<IncidentNote[]> {
  const response = await authFetch(`/incidents/${id}/notes`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}


async function fetchIncidentNetworkEvidence(id: string): Promise<IncidentNetworkEvidence> {
  const response = await authFetch(`/incidents/${id}/network-evidence?window_minutes=120&limit=25`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Failed to load network evidence: ${response.status}`);
  }

  return response.json();
}

async function fetchIncidentDnsEvidence(id: string): Promise<IncidentDnsEvidence> {
  const response = await authFetch(`/incidents/${id}/dns-evidence?window_minutes=120&limit=25`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Failed to load DNS evidence: ${response.status}`);
  }

  return response.json();
}

async function fetchIncidentAiBrief(id: string): Promise<IncidentAiBriefPreview | null> {
  const response = await authFetch(`/incidents/${id}/ai-brief`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Failed to load AI brief: ${response.status}`);
  }

  return response.json();
}

async function fetchIncidentRecommendedPlaybooks(
  id: string,
): Promise<RecommendedPlaybooksResponse> {
  const response = await authFetch(`/incidents/${id}/recommended-playbooks`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Failed to load playbook recommendations: ${response.status}`);
  }

  return response.json();
}

async function generateIncidentRecommendedPlaybooks(
  id: string,
): Promise<RecommendedPlaybooksResponse> {
  const response = await authFetch(`/incidents/${id}/recommended-playbooks`, {
    method: "POST",
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error(`Failed to generate playbook suggestions: ${response.status}`);
  }
  return response.json();
}

async function generateIncidentAiBrief(id: string): Promise<IncidentAiBriefPreview | null> {
  const response = await authFetch(`/incidents/${id}/ai-brief`, {
    method: "POST",
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Failed to generate AI brief: ${response.status}`);
  }

  return response.json();
}

async function fetchIncidentRemediationPlan(id: string): Promise<RemediationPlanPreview | null> {
  const response = await authFetch(`/incidents/${id}/remediation-plan`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Failed to load remediation intelligence: ${response.status}`);
  }

  return response.json();
}

async function generateIncidentRemediationPlan(
  id: string,
): Promise<RemediationPlanPreview | null> {
  const response = await authFetch(`/incidents/${id}/remediation-plan`, {
    method: "POST",
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error(`Failed to generate remediation analysis: ${response.status}`);
  }
  return response.json();
}

async function fetchIncidentRemediationDryRun(id: string): Promise<RemediationDryRunPreview | null> {
  const response = await authFetch(`/incidents/${id}/remediation-dry-run`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Failed to load remediation dry-run: ${response.status}`);
  }

  return response.json();
}

async function fetchIncidentRollbackReadiness(
  id: string,
): Promise<RemediationRollbackReadinessPreview | null> {
  const response = await authFetch(`/incidents/${id}/remediation-rollback-readiness`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Failed to load rollback readiness: ${response.status}`);
  }

  return response.json();
}

async function fetchIncidentRemediationAuditTrail(
  id: string,
): Promise<RemediationAuditTrailPreview | null> {
  const response = await authFetch(`/incidents/${id}/remediation-audit-trail`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Failed to load remediation audit trail: ${response.status}`);
  }

  return response.json();
}

async function fetchIncidentRemediationReplay(
  id: string,
): Promise<RemediationReplayPreview | null> {
  const response = await authFetch(`/incidents/${id}/remediation-replay`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Failed to load remediation replay: ${response.status}`);
  }

  return response.json();
}

async function executeApprovedRemediationAction(
  id: string,
  actionId: string,
): Promise<ControlledSoarExecutionResult> {
  const response = await authFetch(
    `/incidents/${id}/remediation-actions/${encodeURIComponent(actionId)}/execute-approved`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        approval_confirmed: true,
        approval_rationale:
          "Operator confirmed controlled product-only workflow action from Incident Command Room.",
      }),
    },
  );

  const payload = await response.json().catch(() => null);

  if (!response.ok) {
    throw new Error(String(payload?.detail ?? `API error ${response.status}`));
  }

  return payload;
}




function normalizeAiLine(line: string): string {
  return line
    .replace(/^[-*•]\s+/, "")
    .replace(/^\d+[.)]\s+/, "")
    .replace(/^#{1,4}\s*/, "")
    .replace(/^\*\*(.*)\*\*:?$/, "$1")
    .trim();
}

function splitAiSentences(value: string): string[] {
  const normalized = value.replace(/\r\n/g, "\n").trim();

  if (!normalized) return [];

  const withExplicitSections = normalized.replace(
    /\s*(?:\d+[.)]\s*)?(Short executive summary|Executive summary|Recommended checks|Recommended check|Suggested remediation|Suggested remediations|Recommended actions|Next actions):\s*/gi,
    "\n$1:\n"
  );

  const cleanLines = withExplicitSections
    .split("\n")
    .map((line) => normalizeAiLine(line))
    .map((line) => line.replace(/^\d+[.)]?$/, "").trim())
    .filter(Boolean);

  if (cleanLines.length > 1) return cleanLines;

  return normalized
    .split(/(?<=[.!?])\s+(?=[A-Z0-9])/)
    .map((line) => normalizeAiLine(line))
    .map((line) => line.replace(/^\d+[.)]?$/, "").trim())
    .filter(Boolean);
}

function parseAiAnalysis(value: string): ParsedAiSection[] {
  const text = value.replace(/\r\n/g, "\n").trim();
  if (!text) return [];

  const blocks = text
    .split(/\n{2,}/)
    .map((block) => block.trim())
    .filter(Boolean);

  if (blocks.length <= 1) {
    return [{ title: "Investigation narrative", lines: splitAiSentences(text) }];
  }

  return blocks.map((block, index) => {
    const lines = block
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean);

    const first = lines[0] ?? "";
    const looksLikeHeading =
      /^#{1,4}\s+/.test(first) ||
      /^\*\*.*\*\*:?$/.test(first) ||
      /^[A-Z][A-Za-z0-9 /_-]{2,80}:$/.test(first);

    if (looksLikeHeading && lines.length > 1) {
      return {
        title: normalizeAiLine(first).replace(/:$/, ""),
        lines: lines.slice(1).map(normalizeAiLine).filter(Boolean),
      };
    }

    return {
      title: index === 0 ? "Executive assessment" : `Investigation detail ${index}`,
      lines: splitAiSentences(block),
    };
  });
}

function assessmentDecision(incident: IncidentAiAssessmentInput): string {
  const risk = incident.risk_score ?? 0;
  const priority = (incident.recommended_priority ?? "").toUpperCase();

  if (risk >= 80 || priority === "CRITICAL") return "Immediate escalation review";
  if (risk >= 60 || priority === "HIGH") return "Priority analyst investigation";
  if (risk >= 40 || priority === "MEDIUM") return "Standard triage review";
  return "Monitor and validate";
}

function canonicalAiHeading(line: string): string {
  return normalizeAiLine(line)
    .replace(/:$/, "")
    .trim()
    .toLowerCase();
}

function isAiSubsectionHeading(line: string): boolean {
  return AI_SUBSECTION_HEADINGS.includes(canonicalAiHeading(line));
}

function isAiRemediationHeading(line: string): boolean {
  return AI_REMEDIATION_HEADINGS.includes(canonicalAiHeading(line));
}

function stripAiListMarker(line: string): string {
  return normalizeAiLine(line)
    .replace(/^\d+[.)]\s*/, "")
    .replace(/^[a-zA-Z][.)]\s*/, "")
    .replace(/^[-*•]\s*/, "")
    .trim();
}

function splitInlineAiHeading(line: string): { heading: string; rest: string } | null {
  const cleaned = stripAiListMarker(line);

  for (const heading of AI_SUBSECTION_HEADINGS) {
    const pattern = new RegExp(`^(${heading.replace(/ /g, "\\s+")}):\\s*(.*)$`, "i");
    const match = cleaned.match(pattern);

    if (match) {
      return {
        heading: match[1].replace(/\b\w/g, (char) => char.toUpperCase()),
        rest: stripAiListMarker(match[2] ?? ""),
      };
    }
  }

  return null;
}

function pushAiItem(items: HierarchicalAiItem[], item: HierarchicalAiItem | null) {
  if (!item) return;

  const title = stripAiListMarker(item.title);
  const children = item.children.map(stripAiListMarker).filter(Boolean);

  if (!title && children.length === 0) return;

  if (children.length === 0 && isAiSubsectionHeading(title)) {
    return;
  }

  items.push({ title, children });
}

function buildHierarchicalAiItems(lines: string[]): HierarchicalAiItem[] {
  const items: HierarchicalAiItem[] = [];
  let activeSection: HierarchicalAiItem | null = null;

  for (const rawLine of lines) {
    const line = stripAiListMarker(rawLine);

    if (!line) continue;

    const inlineHeading = splitInlineAiHeading(line);

    if (inlineHeading) {
      pushAiItem(items, activeSection);

      activeSection = {
        title: inlineHeading.heading,
        children: [],
      };

      if (inlineHeading.rest) {
        activeSection.children.push(inlineHeading.rest);
      }

      continue;
    }

    if (isAiSubsectionHeading(line)) {
      pushAiItem(items, activeSection);

      activeSection = {
        title: line.replace(/:$/, ""),
        children: [],
      };

      continue;
    }

    if (activeSection) {
      activeSection.children.push(line);
      continue;
    }

    pushAiItem(items, {
      title: line,
      children: [],
    });
  }

  pushAiItem(items, activeSection);

  return items.filter((item) => item.title || item.children.length > 0);
}

function dedupeAiItems(items: HierarchicalAiItem[]): HierarchicalAiItem[] {
  const seen = new Set<string>();

  return items.filter((item) => {
    const key = `${item.title}|${item.children.join("|")}`.toLowerCase();

    if (seen.has(key)) return false;

    seen.add(key);
    return true;
  });
}

function remediationItemsFromAiSections(
  sections: ParsedAiSection[]
): HierarchicalAiItem[] {
  const items: HierarchicalAiItem[] = [];

  for (const section of sections) {
    const sectionIsRemediation = isAiRemediationHeading(section.title);
    const structuredItems = buildHierarchicalAiItems(section.lines);

    if (sectionIsRemediation) {
      for (const item of structuredItems) {
        items.push(item);
      }

      if (structuredItems.length === 0) {
        for (const line of section.lines) {
          items.push({ title: line, children: [] });
        }
      }

      continue;
    }

    for (const item of structuredItems) {
      if (!isAiRemediationHeading(item.title)) continue;

      if (item.children.length > 0) {
        for (const child of item.children) {
          items.push({ title: child, children: [] });
        }
      } else {
        items.push(item);
      }
    }
  }

  return dedupeAiItems(items).filter((item) => item.title || item.children.length > 0);
}

function contextRemediationItems(
  incident: IncidentAiAssessmentInput
): HierarchicalAiItem[] {
  const host = incident.agent ?? "affected host";
  const rule = incident.rule ?? "the triggering Wazuh rule";
  const risk = incident.risk_score ?? 0;
  const correlationScore = incident.correlation_score ?? 0;
  const actions: HierarchicalAiItem[] = [
    {
      title: "Validate and preserve evidence",
      children: [
        `Review raw Wazuh alert, ${rule}, affected host ${host}, timestamps and audit context before changing status.`,
      ],
    },
    {
      title: "Scope affected activity",
      children: [
        "Check recent alerts from the same host, user, source IP and detection family.",
      ],
    },
  ];

  if (risk >= 60 || (incident.recommended_priority ?? "").toUpperCase() === "HIGH") {
    actions.push({
      title: "Prepare containment decision",
      children: [
        `Prioritize host ${host} for containment review, credential checks and endpoint telemetry validation.`,
      ],
    });
  }

  if (correlationScore > 0 || incident.correlation_type || incident.attack_chain) {
    actions.push({
      title: "Remediate correlated chain",
      children: [
        `Use ${incident.correlation_type ?? "correlation context"} and ${incident.attack_chain ?? "attack chain context"} to identify upstream and downstream tasks.`,
      ],
    });
  }

  actions.push({
    title: "Document closure criteria",
    children: [
      "Record validation, remediation outcome and residual risk before moving to a terminal status.",
    ],
  });

  return actions;
}

function remediationPhase(item: HierarchicalAiItem): RemediationPhase {
  const text = `${item.title} ${item.children.join(" ")}`.toLowerCase();

  if (/\b(close|closure|document|residual|resolved|false_positive|false positive)\b/.test(text)) {
    return "Close";
  }

  if (/\b(contain|containment|isolate|block|disable|credential|quarantine|escalat)\b/.test(text)) {
    return "Contain";
  }

  if (/\b(remediate|remove|patch|recover|restore|reset|harden|eradicate)\b/.test(text)) {
    return "Remediate";
  }

  return "Validate";
}

function Panel({
  title,
  description,
  icon,
  children,
}: {
  title: string;
  description?: string;
  icon?: ReactNode;
  children: ReactNode;
}) {
  return (
    <EnterprisePanel
      title={
        <span className="flex items-center gap-2">
          {icon && <span className="text-cyan-300">{icon}</span>}
          <span>{title}</span>
        </span>
      }
      description={description}
    >
      {children}
    </EnterprisePanel>
  );
}

function Badge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <EnterpriseBadge tone={tone} size="compact">
      {children}
    </EnterpriseBadge>
  );
}

function EmptyState({ label }: { label: string }) {
  return (
    <div className="rounded-md border border-slate-800 bg-slate-950 px-2 py-1.5 text-xs text-slate-500">
      {label}
    </div>
  );
}

function DenseField({ label, value }: { label: string; value?: string | number | null }) {
  return (
    <div className="min-w-0 bg-slate-950 px-2.5 py-2">
      <div className="text-[11px] font-medium text-slate-500">
        {label}
      </div>
      <div className="mt-0.5 line-clamp-2 break-words text-xs leading-5 text-slate-200">
        {value || "-"}
      </div>
    </div>
  );
}

function CommandButton({
  children,
  tone = "neutral",
  disabled,
  onClick,
}: {
  children: ReactNode;
  tone?: "neutral" | "primary" | "success";
  disabled?: boolean;
  onClick?: () => void;
}) {
  return (
    <EnterpriseButton
      onClick={onClick}
      disabled={disabled}
      tone={tone === "neutral" ? "secondary" : tone}
      size="xs"
    >
      {children}
    </EnterpriseButton>
  );
}

function ResponseBoard({
  incident,
  sections,
  remediationPlan,
  remediationLoading = false,
  remediationError = null,
}: {
  incident: IncidentAiAssessmentInput;
  sections: ParsedAiSection[];
  remediationPlan?: RemediationPlanPreview | null;
  remediationLoading?: boolean;
  remediationError?: string | null;
}) {
  const recommendedActions = remediationPlan?.plan?.recommended_actions ?? [];
  const legacyActions = remediationPlan?.plan?.actions ?? [];
  const containmentStrategy = remediationPlan?.plan?.containment_strategy ?? [];
  const intelligenceItems: HierarchicalAiItem[] = recommendedActions.map((action) => ({
    title: action.title || action.action_type || "Recommended action",
    children: [
      action.description,
      action.approval_requirement ? `Approval: ${action.approval_requirement}` : "",
      action.risk_level ? `Risk: ${action.risk_level}` : "",
      typeof action.rollback_possible === "boolean"
        ? `Rollback: ${action.rollback_possible ? "possible" : "not confirmed"}`
        : "",
      ...(action.evidence_basis ?? []).map((item) => `Evidence: ${item}`),
    ].filter((value): value is string => Boolean(value)),
  }));
  const containmentItems: HierarchicalAiItem[] = containmentStrategy.map((item) => ({
    title: item.title || "Containment action",
    children: [
      item.description,
      item.priority ? `Priority: ${item.priority}` : "",
      typeof item.requires_approval === "boolean"
        ? `Approval: ${item.requires_approval ? "required" : "review"}`
        : "",
      item.business_risk ? `Business risk: ${item.business_risk}` : "",
      item.operational_precautions ? `Precaution: ${item.operational_precautions}` : "",
    ].filter((value): value is string => Boolean(value)),
  }));
  const legacyItems: HierarchicalAiItem[] =
    legacyActions.map((action) => ({
      title: action.title || action.action_type || "Recommended action",
      children: [
        action.description,
        action.approval_requirement ? `Approval: ${action.approval_requirement}` : "",
        `Risk: ${action.risk?.level ?? "UNKNOWN"}`,
        action.command_preview ? `Preview: ${action.command_preview}` : "",
      ].filter((value): value is string => Boolean(value)),
    })) ?? [];
  const structuredItems =
    intelligenceItems.length > 0
      ? intelligenceItems
      : legacyItems.length > 0
        ? legacyItems
        : containmentItems;
  const aiItems = remediationItemsFromAiSections(sections);
  const items =
    structuredItems.length > 0
      ? structuredItems
      : aiItems.length > 0
        ? aiItems
        : contextRemediationItems(incident);
  const source = remediationPlan?.source;
  let sourceLabel = "Context generated";

  if (source === "local_ai") {
    sourceLabel = "Local AI remediation";
  } else if (source === "deterministic_fallback") {
    sourceLabel = "Fallback remediation";
  } else if (legacyItems.length > 0) {
    sourceLabel = "Structured plan";
  } else if (aiItems.length > 0) {
    sourceLabel = "AI output";
  }
  const phases: Array<{
    key: RemediationPhase;
    description: string;
    items: HierarchicalAiItem[];
  }> = [
    {
      key: "Validate",
      description: "Confirm evidence and scope.",
      items: items.filter((item) => remediationPhase(item) === "Validate"),
    },
    {
      key: "Contain",
      description: "Limit impact and exposure.",
      items: items.filter((item) => remediationPhase(item) === "Contain"),
    },
    {
      key: "Remediate",
      description: "Remove cause and recover.",
      items: items.filter((item) => remediationPhase(item) === "Remediate"),
    },
    {
      key: "Close",
      description: "Document outcome and residual risk.",
      items: items.filter((item) => remediationPhase(item) === "Close"),
    },
  ];

  return (
    <div className="overflow-hidden rounded-md border border-slate-800 bg-slate-950">
      <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900/70 px-2.5 py-1.5">
        <div className="text-[11px] font-semibold text-slate-400">
          Response board
        </div>
        <span className="inline-flex h-5 items-center rounded-sm border border-slate-700 bg-slate-950 px-2 text-[11px] leading-none text-slate-400">
          {sourceLabel}
        </span>
      </div>

      {(remediationLoading && structuredItems.length === 0) || remediationError ? (
        <div className="space-y-1.5 border-b border-slate-800 bg-slate-950 px-2.5 py-2">
          {remediationLoading && structuredItems.length === 0 && (
            <div className="text-[12px] leading-4 text-cyan-200">
              Generating remediation intelligence...
            </div>
          )}
          {remediationError && (
            <div className="text-[12px] leading-4 text-amber-300">
              Remediation intelligence unavailable. Showing AI/context fallback.
            </div>
          )}
        </div>
      ) : null}

      <div className="grid gap-px bg-slate-800 lg:grid-cols-4">
        {phases.map((phase) => (
          <div key={phase.key} className="min-h-32 bg-slate-950">
            <div className="border-b border-slate-800 px-2.5 py-2">
              <div className="text-[11px] font-semibold text-emerald-300">
                {phase.key}
              </div>
              <div className="mt-0.5 text-[12px] leading-4 text-slate-500">
                {phase.description}
              </div>
            </div>

            <div className="divide-y divide-slate-800">
              {phase.items.length === 0 ? (
                <div className="px-2.5 py-2 text-xs text-slate-600">No action.</div>
              ) : (
                phase.items.map((item, index) => (
                  <div key={`${phase.key}-${item.title}-${index}`} className="px-2.5 py-2">
                    <div className="text-xs font-semibold leading-5 text-slate-100">
                      {item.title}
                    </div>
                    <div className="mt-0.5 line-clamp-2 text-[12px] leading-4 text-slate-400">
                      {item.children.join(" ") || "-"}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function RemediationDryRunPanel({
  dryRun,
  loading = false,
  error = null,
  waitingForPlan = false,
}: {
  dryRun?: RemediationDryRunPreview | null;
  loading?: boolean;
  error?: string | null;
  waitingForPlan?: boolean;
}) {
  if (waitingForPlan && !dryRun) {
    return (
      <div className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs text-slate-400">
        Waiting for remediation plan before dry-run simulation.
      </div>
    );
  }

  if (loading && !dryRun) {
    return (
      <div className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs text-cyan-200">
        Simulation pending...
      </div>
    );
  }

  if (error && !dryRun) {
    return (
      <div className="rounded-md border border-amber-900/70 bg-amber-950/20 px-2.5 py-2 text-xs leading-5 text-amber-300">
        Dry-run simulation unavailable. No remediation action was executed.
      </div>
    );
  }

  if (!dryRun) {
    return <EmptyState label="No dry-run simulation available." />;
  }

  const topFindings = dryRun.findings.slice(0, 4);
  const blockers = [
    ...dryRun.rollback_readiness.blockers,
    ...dryRun.findings
      .filter((finding) => finding.severity === "HIGH" || finding.severity === "CRITICAL")
      .map((finding) => finding.description),
  ].slice(0, 4);
  const approvalGates = dryRun.approval_gates.slice(0, 3);

  return (
    <div className="overflow-hidden rounded-md border border-slate-800 bg-slate-950">
      <div className="flex flex-col gap-2 border-b border-slate-800 bg-slate-900/70 px-2.5 py-2 lg:flex-row lg:items-start lg:justify-between">
        <div>
          <div className="text-[11px] font-semibold text-cyan-300">
            Remediation dry-run
          </div>
          <p className="mt-1 max-w-3xl text-xs leading-5 text-slate-400">
            {dryRun.summary}
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap gap-1.5">
          <Badge tone={toneForDryRunStatus(dryRun.status)}>{dryRun.status}</Badge>
          <Badge tone={dryRun.human_approval_required ? "warning" : "neutral"}>
            Approval {dryRun.human_approval_required ? "required" : "not required"}
          </Badge>
        </div>
      </div>

      <div className="grid gap-px bg-slate-800 lg:grid-cols-4">
        <DenseField label="Execution supported" value={dryRun.execution_supported ? "true" : "false"} />
        <DenseField label="State mutated" value={dryRun.state_mutated ? "true" : "false"} />
        <DenseField label="Rollback readiness" value={dryRun.rollback_readiness.status} />
        <DenseField label="Source" value={dryRun.source} />
      </div>

      <div className="grid gap-px bg-slate-800 lg:grid-cols-[1.15fr_0.85fr]">
        <div className="space-y-2 bg-slate-950 p-2.5">
          <div className="text-[11px] font-semibold text-slate-500">
            Findings
          </div>
          {topFindings.length === 0 ? (
            <EmptyState label="No findings returned by the dry-run." />
          ) : (
            <div className="divide-y divide-slate-800 rounded-md border border-slate-800">
              {topFindings.map((finding, index) => (
                <div key={`${finding.status}-${index}`} className="px-2.5 py-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={toneForDryRunStatus(finding.status)}>{finding.status}</Badge>
                    <span className="text-xs font-semibold text-slate-100">{finding.title}</span>
                  </div>
                  <p className="mt-1 text-[12px] leading-4 text-slate-400">
                    {finding.description}
                  </p>
                  {finding.recommendation && (
                    <p className="mt-1 text-[12px] leading-4 text-cyan-200">
                      {finding.recommendation}
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-2 bg-slate-950 p-2.5">
          <div className="text-[11px] font-semibold text-slate-500">
            Governance gates
          </div>
          <div className="space-y-1.5">
            {approvalGates.map((gate) => (
              <div key={gate.action_id} className="rounded-md border border-slate-800 bg-slate-900/50 p-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone={gate.current_state === "MISSING" ? "warning" : "neutral"}>
                    {gate.current_state}
                  </Badge>
                  <span className="text-xs font-semibold text-slate-100">{gate.action_title}</span>
                </div>
                <p className="mt-1 text-[12px] leading-4 text-slate-400">
                  {gate.approval_requirement}: {gate.reason}
                </p>
              </div>
            ))}
          </div>

          {blockers.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] font-semibold text-red-300">
                Blockers
              </div>
              {blockers.map((blocker, index) => (
                <div key={`${blocker}-${index}`} className="text-[12px] leading-4 text-slate-300">
                  {blocker}
                </div>
              ))}
            </div>
          )}

          <div className="space-y-1.5">
            <div className="text-[11px] font-semibold text-slate-500">
              Next safe steps
            </div>
            {dryRun.next_safe_steps.slice(0, 4).map((step) => (
              <div key={step} className="text-[12px] leading-4 text-slate-300">
                {step}
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

function RollbackReadinessPanel({
  readiness,
  loading = false,
  error = null,
  waitingForPlan = false,
}: {
  readiness?: RemediationRollbackReadinessPreview | null;
  loading?: boolean;
  error?: string | null;
  waitingForPlan?: boolean;
}) {
  if (waitingForPlan && !readiness) {
    return (
      <div className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs text-slate-400">
        Waiting for remediation plan before rollback readiness assessment.
      </div>
    );
  }

  if (loading && !readiness) {
    return (
      <div className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs text-cyan-200">
        Rollback readiness pending...
      </div>
    );
  }

  if (error && !readiness) {
    return (
      <div className="rounded-md border border-amber-900/70 bg-amber-950/20 px-2.5 py-2 text-xs leading-5 text-amber-300">
        Rollback readiness unavailable. No rollback or remediation action was executed.
      </div>
    );
  }

  if (!readiness) {
    return <EmptyState label="No rollback readiness available." />;
  }

  const actions = readiness.actions.slice(0, 4);
  const blockers = readiness.blockers.slice(0, 4);
  const warnings = readiness.warnings.slice(0, 4);

  return (
    <div className="overflow-hidden rounded-md border border-slate-800 bg-slate-950">
      <div className="flex flex-col gap-2 border-b border-slate-800 bg-slate-900/70 px-2.5 py-2 lg:flex-row lg:items-start lg:justify-between">
        <div>
          <div className="text-[11px] font-semibold text-cyan-300">
            Rollback readiness
          </div>
          <p className="mt-1 max-w-3xl text-xs leading-5 text-slate-400">
            {readiness.summary}
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap gap-1.5">
          <Badge tone={toneForRollbackStatus(readiness.overall_status)}>
            {readiness.overall_status}
          </Badge>
          <Badge tone="warning">Human approval</Badge>
        </div>
      </div>

      <div className="grid gap-px bg-slate-800 lg:grid-cols-4">
        <DenseField label="Rollback execution" value={readiness.rollback_execution_supported ? "true" : "false"} />
        <DenseField label="Execution supported" value={readiness.execution_supported ? "true" : "false"} />
        <DenseField label="Actions assessed" value={readiness.actions.length} />
        <DenseField label="Source" value={readiness.source} />
      </div>

      <div className="grid gap-px bg-slate-800 lg:grid-cols-[1.2fr_0.8fr]">
        <div className="space-y-2 bg-slate-950 p-2.5">
          <div className="text-[11px] font-semibold text-slate-500">
            Action readiness
          </div>
          {actions.length === 0 ? (
            <EmptyState label="No remediation actions were available for rollback assessment." />
          ) : (
            <div className="divide-y divide-slate-800 rounded-md border border-slate-800">
              {actions.map((action) => (
                <div key={action.action_id} className="px-2.5 py-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={toneForRollbackStatus(action.rollback_status)}>
                      {action.rollback_status}
                    </Badge>
                    <Badge tone={toneForRisk(action.rollback_risk === "CRITICAL" ? 90 : action.rollback_risk === "HIGH" ? 70 : action.rollback_risk === "MEDIUM" ? 45 : 20)}>
                      {action.rollback_risk}
                    </Badge>
                    <span className="text-xs font-semibold text-slate-100">{action.title}</span>
                  </div>
                  <p className="mt-1 text-[12px] leading-4 text-slate-400">
                    {action.action_type} · rollback {action.rollback_available ? "available for review" : "not ready"}
                    {action.approval_required ? " · approval required" : ""}
                  </p>
                  {action.rollback_steps[0] && (
                    <p className="mt-1 line-clamp-2 text-[12px] leading-4 text-cyan-200">
                      {action.rollback_steps[0]}
                    </p>
                  )}
                  {action.validation_steps[0] && (
                    <p className="mt-1 line-clamp-2 text-[12px] leading-4 text-slate-400">
                      Validation: {action.validation_steps[0]}
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-2 bg-slate-950 p-2.5">
          {blockers.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] font-semibold text-red-300">
                Blockers
              </div>
              {blockers.map((blocker, index) => (
                <div key={`${blocker}-${index}`} className="text-[12px] leading-4 text-slate-300">
                  {blocker}
                </div>
              ))}
            </div>
          )}

          {warnings.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] font-semibold text-orange-300">
                Warnings
              </div>
              {warnings.map((warning, index) => (
                <div key={`${warning}-${index}`} className="text-[12px] leading-4 text-slate-300">
                  {warning}
                </div>
              ))}
            </div>
          )}

          <div className="space-y-1.5">
            <div className="text-[11px] font-semibold text-slate-500">
              Notes
            </div>
            {readiness.notes.slice(0, 3).map((note) => (
              <div key={note} className="text-[12px] leading-4 text-slate-300">
                {note}
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

function RemediationAuditTrailPanel({
  auditTrail,
  loading = false,
  error = null,
  waitingForPlan = false,
}: {
  auditTrail?: RemediationAuditTrailPreview | null;
  loading?: boolean;
  error?: string | null;
  waitingForPlan?: boolean;
}) {
  if (waitingForPlan && !auditTrail) {
    return (
      <div className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs text-slate-400">
        Waiting for remediation plan before governance audit trail.
      </div>
    );
  }

  if (loading && !auditTrail) {
    return (
      <div className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs text-cyan-200">
        Audit trail pending...
      </div>
    );
  }

  if (error && !auditTrail) {
    return (
      <div className="rounded-md border border-amber-900/70 bg-amber-950/20 px-2.5 py-2 text-xs leading-5 text-amber-300">
        Remediation audit trail unavailable. No remediation action was executed.
      </div>
    );
  }

  if (!auditTrail) {
    return <EmptyState label="No remediation audit trail available." />;
  }

  const records = auditTrail.records.slice(0, 6);

  return (
    <div className="overflow-hidden rounded-md border border-slate-800 bg-slate-950">
      <div className="flex flex-col gap-2 border-b border-slate-800 bg-slate-900/70 px-2.5 py-2 lg:flex-row lg:items-start lg:justify-between">
        <div>
          <div className="text-[11px] font-semibold text-cyan-300">
            Remediation audit trail
          </div>
          <p className="mt-1 max-w-3xl text-xs leading-5 text-slate-400">
            Read-only chain of planning, approval gates, dry-run, rollback readiness and execution boundary.
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap gap-1.5">
          <Badge tone={auditTrail.summary.execution_blocked ? "danger" : "success"}>
            {auditTrail.summary.execution_blocked ? "Execution blocked" : "Reviewed"}
          </Badge>
          <Badge tone={auditTrail.summary.approval_required ? "warning" : "neutral"}>
            Approval {auditTrail.summary.approval_required ? "required" : "not required"}
          </Badge>
        </div>
      </div>

      <div className="grid gap-px bg-slate-800 lg:grid-cols-4">
        <DenseField label="Execution supported" value={auditTrail.execution_supported ? "true" : "false"} />
        <DenseField label="Execution attempted" value={auditTrail.summary.execution_attempted ? "true" : "false"} />
        <DenseField label="Audit records" value={auditTrail.records.length} />
        <DenseField label="Source" value={auditTrail.source} />
      </div>

      <div className="grid gap-px bg-slate-800 lg:grid-cols-[1.25fr_0.75fr]">
        <div className="bg-slate-950 p-2.5">
          {records.length === 0 ? (
            <EmptyState label="No audit events were returned." />
          ) : (
            <div className="divide-y divide-slate-800 rounded-md border border-slate-800">
              {records.map((record) => (
                <div key={record.event_id} className="px-2.5 py-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={toneForPolicyStatus(record.policy_status)}>
                      {record.policy_status}
                    </Badge>
                    <span className="text-xs font-semibold text-slate-100">
                      {record.event_type}
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] text-slate-500">
                    {formatTimestamp(record.timestamp)} · {record.actor} · {record.actor_role}
                  </div>
                  <p className="mt-1 text-[12px] leading-4 text-slate-300">
                    {record.summary}
                  </p>
                  <p className="mt-1 line-clamp-2 text-[12px] leading-4 text-slate-500">
                    {record.rationale}
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-2 bg-slate-950 p-2.5">
          <div className="grid gap-px overflow-hidden rounded-md border border-slate-800 bg-slate-800">
            <DenseField label="Plan generated" value={auditTrail.summary.plan_generated ? "true" : "false"} />
            <DenseField label="Dry-run completed" value={auditTrail.summary.dry_run_completed ? "true" : "false"} />
            <DenseField label="Rollback checked" value={auditTrail.summary.rollback_readiness_checked ? "true" : "false"} />
          </div>

          <div className="space-y-1.5">
            <div className="text-[11px] font-semibold text-slate-500">
              Notes
            </div>
            {auditTrail.notes.slice(0, 3).map((note) => (
              <div key={note} className="text-[12px] leading-4 text-slate-300">
                {note}
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

function AnalystNotesPanel({
  notes,
  noteDraft,
  savingNote,
  canOperate,
  isViewer,
  onNoteDraftChange,
  onAddNote,
}: {
  notes: IncidentNote[];
  noteDraft: string;
  savingNote: boolean;
  canOperate: boolean;
  isViewer: boolean;
  onNoteDraftChange: (value: string) => void;
  onAddNote: () => void;
}) {
  return (
    <div className="space-y-3">
      {isViewer && (
        <p className="text-sm text-slate-500">
          Read-only access: your role can review existing analyst notes but cannot add new notes.
        </p>
      )}

      {canOperate && (
        <div className="space-y-2">
          <label htmlFor="incident-note-draft" className="sr-only">
            New analyst note
          </label>
          <textarea
            id="incident-note-draft"
            value={noteDraft}
            onChange={(event) => onNoteDraftChange(event.target.value)}
            placeholder="Write an analyst note..."
            className={cx(
              SOC_CONTROL_CLASSES.input,
              SOC_CONTROL_CLASSES.focus,
              "min-h-20 w-full px-3 py-2 text-sm leading-6"
            )}
          />
          <div className="flex justify-end">
            <EnterpriseButton
              tone="primary"
              size="xs"
              onClick={onAddNote}
              disabled={savingNote || !noteDraft.trim()}
            >
              {savingNote ? "Saving..." : "Add note"}
            </EnterpriseButton>
          </div>
        </div>
      )}

      {notes.length === 0 ? (
        <p className="text-sm text-slate-500">No analyst notes yet.</p>
      ) : (
        <ul className="max-h-96 divide-y divide-slate-800 overflow-auto">
          {notes.map((note) => (
            <li key={note.id} className="py-3 first:pt-0">
              <div className="mb-1 text-xs text-slate-500">
                {note.created_by ?? "local_analyst"} · {formatTimestamp(note.created_at)}
              </div>
              <p className="whitespace-pre-wrap text-sm leading-6 text-slate-200">{note.note}</p>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function GovernanceList({
  title,
  items,
  emptyLabel,
  tone = "neutral",
}: {
  title: string;
  items?: string[] | null;
  emptyLabel: string;
  tone?: Tone;
}) {
  const values = (items ?? []).filter(Boolean).slice(0, 4);
  const classes = toneClasses(tone);

  return (
    <div className="rounded-md border border-slate-800 bg-slate-950">
      <div className={`border-b border-slate-800 px-2.5 py-1.5 text-[11px] font-semibold ${classes.text}`}>
        {title}
      </div>
      {values.length === 0 ? (
        <div className="px-2.5 py-2 text-[12px] leading-4 text-slate-500">
          {emptyLabel}
        </div>
      ) : (
        <div className="divide-y divide-slate-800">
          {values.map((item, index) => (
            <div key={`${title}-${item}-${index}`} className="px-2.5 py-2 text-[12px] leading-4 text-slate-300">
              {item}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function AIGovernancePanel({
  governance,
  loading = false,
  error = null,
}: {
  governance?: AIGovernancePreview | null;
  loading?: boolean;
  error?: string | null;
}) {
  if (loading && !governance) {
    return (
      <div className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs text-cyan-200">
        AI governance assessment pending with remediation intelligence.
      </div>
    );
  }

  if (error && !governance) {
    return (
      <div className="rounded-md border border-amber-900/70 bg-amber-950/20 px-2.5 py-2 text-xs leading-5 text-amber-300">
        AI governance assessment unavailable. Treat remediation guidance as advisory and require human review.
      </div>
    );
  }

  if (!governance) {
    return <EmptyState label="No structured AI governance assessment is available for this remediation plan." />;
  }

  const status = governance.status ?? "REQUIRES_REVIEW";
  const evidenceCoverage = governance.evidence_coverage ?? "UNKNOWN";
  const confidence = typeof governance.confidence_score === "number"
    ? governance.confidence_score
    : 0;
  const safetyLabels = (governance.safety_labels ?? []).slice(0, 5);

  return (
    <div className="overflow-hidden rounded-md border border-slate-800 bg-slate-950">
      <div className="flex flex-col gap-2 border-b border-slate-800 bg-slate-900/70 px-2.5 py-2 lg:flex-row lg:items-start lg:justify-between">
        <div>
          <div className="text-[11px] font-semibold text-cyan-300">
            AI Governance
          </div>
          <p className="mt-1 max-w-3xl text-xs leading-5 text-slate-400">
            Structured safeguard assessment for AI-generated remediation guidance. Recommendations remain advisory until validated by a human analyst.
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap gap-1.5">
          <Badge tone={toneForGovernanceStatus(status)}>{status}</Badge>
          <Badge tone={toneForEvidenceCoverage(evidenceCoverage)}>
            Evidence {evidenceCoverage}
          </Badge>
          <Badge tone={governance.human_review_required === false ? "neutral" : "warning"}>
            Human review {governance.human_review_required === false ? "not flagged" : "required"}
          </Badge>
        </div>
      </div>

      <div className="grid gap-px bg-slate-800 md:grid-cols-2 xl:grid-cols-4">
        <DenseField label="Confidence" value={`${confidence}/100`} />
        <DenseField label="Evidence coverage" value={evidenceCoverage} />
        <DenseField label="Unsupported claims" value={governance.unsupported_claims?.length ?? 0} />
        <DenseField label="Assumptions" value={governance.assumptions?.length ?? 0} />
      </div>

      {safetyLabels.length > 0 && (
        <div className="border-b border-slate-800 bg-slate-950 px-2.5 py-2">
          <div className="flex flex-wrap gap-1.5">
            {safetyLabels.map((label) => (
              <Badge key={label} tone={label === "NO_EXECUTION" || label === "EXECUTION_DISABLED" ? "neutral" : "primary"}>
                {label}
              </Badge>
            ))}
          </div>
        </div>
      )}

      <div className="grid gap-px bg-slate-800 xl:grid-cols-2">
        <div className="grid gap-2 bg-slate-950 p-2.5">
          <GovernanceList
            title="Policy warnings"
            items={governance.policy_warnings}
            emptyLabel="No policy warnings were reported."
            tone="warning"
          />
          <GovernanceList
            title="Limitations"
            items={governance.limitations}
            emptyLabel="No explicit limitations were reported."
          />
        </div>
        <div className="grid gap-2 bg-slate-950 p-2.5">
          <GovernanceList
            title="Unsupported claims"
            items={governance.unsupported_claims}
            emptyLabel="No unsupported claims were reported."
            tone="danger"
          />
          <GovernanceList
            title="Assumptions"
            items={governance.assumptions}
            emptyLabel="No assumptions were reported."
            tone="primary"
          />
        </div>
      </div>
    </div>
  );
}

function ReplaySimulationPanel({
  replay,
  loading = false,
  error = null,
  waitingForPlan = false,
  canOperate = false,
  isViewer = false,
  executionResult = null,
  executionLoadingActionId = null,
  executionError = null,
  onExecuteApprovedAction,
}: {
  replay?: RemediationReplayPreview | null;
  loading?: boolean;
  error?: string | null;
  waitingForPlan?: boolean;
  canOperate?: boolean;
  isViewer?: boolean;
  executionResult?: ControlledSoarExecutionResult | null;
  executionLoadingActionId?: string | null;
  executionError?: string | null;
  onExecuteApprovedAction?: (actionId: string) => void;
}) {
  const [confirmedActionId, setConfirmedActionId] = useState<string | null>(null);

  if (waitingForPlan && !replay) {
    return (
      <div className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs text-slate-400">
        Waiting for remediation plan before replay simulation.
      </div>
    );
  }

  if (loading && !replay) {
    return (
      <div className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs text-cyan-200">
        Replay simulation pending...
      </div>
    );
  }

  if (error && !replay) {
    return (
      <div className="rounded-md border border-amber-900/70 bg-amber-950/20 px-2.5 py-2 text-xs leading-5 text-amber-300">
        Replay simulation unavailable. No remediation or rollback action was executed.
      </div>
    );
  }

  if (!replay) {
    return <EmptyState label="No replay simulation available." />;
  }

  const blockers = replay.blockers.slice(0, 4);
  const warnings = replay.warnings.slice(0, 4);
  const finalStatus = replay.timeline.at(-1)?.status ?? "REQUIRES_REVIEW";

  return (
    <div className="overflow-hidden rounded-md border border-slate-800 bg-slate-950">
      <div className="flex flex-col gap-2 border-b border-slate-800 bg-slate-900/70 px-2.5 py-2 lg:flex-row lg:items-start lg:justify-between">
        <div>
          <div className="text-[11px] font-semibold text-cyan-300">
            Replay Simulation
          </div>
          <p className="mt-1 max-w-3xl text-xs leading-5 text-slate-400">
            {replay.summary}
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap gap-1.5">
          <Badge tone="neutral">{replay.replay_mode.replaceAll("_", " ")}</Badge>
          <Badge tone={toneForReplayStatus(finalStatus)}>{finalStatus}</Badge>
          <Badge tone={replay.human_decision_required ? "warning" : "neutral"}>
            Human decision {replay.human_decision_required ? "required" : "not flagged"}
          </Badge>
        </div>
      </div>

      <div className="grid gap-px bg-slate-800 md:grid-cols-2 xl:grid-cols-4">
        <DenseField label="Execution supported" value={replay.execution_supported ? "true" : "false"} />
        <DenseField label="State mutated" value={replay.state_mutated ? "true" : "false"} />
        <DenseField label="Actions replayed" value={replay.proposed_actions.length} />
        <DenseField label="Source" value={replay.source} />
      </div>

      <div className="grid gap-px bg-slate-800 xl:grid-cols-[1.2fr_0.8fr]">
        <div className="space-y-2 bg-slate-950 p-2.5">
          <div className="text-[11px] font-semibold text-slate-500">
            Phase timeline
          </div>
          <div className="divide-y divide-slate-800 rounded-md border border-slate-800">
            {replay.timeline.map((entry) => (
              <div key={`${entry.step}-${entry.phase}`} className="grid grid-cols-[2rem_1fr] gap-2 px-2.5 py-2">
                <div className="flex h-6 w-6 items-center justify-center rounded-sm border border-slate-700 bg-slate-900 text-[11px] font-semibold text-slate-300">
                  {entry.step}
                </div>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={toneForReplayStatus(entry.status)}>{entry.status}</Badge>
                    <span className="text-xs font-semibold text-slate-100">
                      {entry.title}
                    </span>
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-500">
                    {entry.phase.replaceAll("_", " ")}
                  </div>
                  <p className="mt-1 text-[12px] leading-4 text-slate-400">
                    {entry.description}
                  </p>
                  {entry.policy_notes.length > 0 && (
                    <p className="mt-1 line-clamp-2 text-[12px] leading-4 text-cyan-200">
                      {entry.policy_notes.join(" ")}
                    </p>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-2 bg-slate-950 p-2.5">
          <div className="text-[11px] font-semibold text-slate-500">
            Proposed action replay
          </div>
          {replay.proposed_actions.length === 0 ? (
            <EmptyState label="No proposed actions were included in the replay." />
          ) : (
            <div className="divide-y divide-slate-800 rounded-md border border-slate-800">
              {replay.proposed_actions.slice(0, 4).map((action, index) => {
                const actionId = action.action_id ?? "";
                const supportStatus = action.controlled_execution_supported
                  ? "Supported"
                  : "Not supported";
                const gateStatus = action.policy_gate_status ?? "REQUIRES_REVIEW";
                const rollbackBlocked = ["BLOCKED", "MISSING", "UNKNOWN", "NOT_READY"].includes(
                  action.rollback_status,
                );
                const dryRunBlocked = action.dry_run_status === "BLOCKED";
                const governanceBlocked = action.governance_status === "BLOCKED";
                const confirmed = confirmedActionId === actionId;
                const loadingAction = executionLoadingActionId === actionId;
                const canExecute =
                  canOperate &&
                  !isViewer &&
                  Boolean(actionId) &&
                  Boolean(action.controlled_execution_supported) &&
                  !dryRunBlocked &&
                  !rollbackBlocked &&
                  !governanceBlocked &&
                  confirmed &&
                  !loadingAction;
                const actionResult =
                  executionResult?.action_id === actionId ? executionResult : null;

                return (
                  <div key={`${action.action_type}-${index}`} className="px-2.5 py-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone={action.approval_required ? "warning" : "neutral"}>
                        Approval {action.approval_required ? "required" : "not required"}
                      </Badge>
                      <Badge tone={toneForReplayStatus(action.dry_run_status)}>
                        {action.dry_run_status}
                      </Badge>
                      <Badge tone={action.controlled_execution_supported ? "success" : "neutral"}>
                        {supportStatus}
                      </Badge>
                    </div>
                    <div className="mt-1 text-xs font-semibold text-slate-100">
                      {action.title}
                    </div>
                    <div className="mt-0.5 text-[12px] leading-4 text-slate-400">
                      {action.action_type} · rollback {action.rollback_status} · governance {action.governance_status}
                    </div>
                    <div className="mt-1 text-[12px] leading-4 text-slate-500">
                      {action.controlled_execution_supported
                        ? `${action.execution_label ?? "Internal workflow action"} · ${action.controlled_action_type ?? "ALLOWLISTED"} · gate ${gateStatus}`
                        : action.unsupported_reason ?? "Requires external connector or playbook integration."}
                    </div>

                    {action.controlled_execution_supported && (
                      <div className="mt-2 space-y-1.5 rounded-md border border-slate-800 bg-slate-950 p-2">
                        <label className="flex items-start gap-2 text-[12px] leading-4 text-slate-400">
                          <input
                            type="checkbox"
                            className="mt-0.5 h-3.5 w-3.5 rounded border-slate-700 bg-slate-950"
                            checked={confirmed}
                            disabled={!canOperate || isViewer || loadingAction}
                            onChange={(event) => {
                              setConfirmedActionId(event.target.checked ? actionId : null);
                            }}
                          />
                          <span>
                            I confirm human approval. This creates internal task/note/audit records only; no endpoint, identity, firewall or host action is executed.
                          </span>
                        </label>
                        <div className="flex flex-wrap items-center gap-2">
                          <CommandButton
                            tone="primary"
                            disabled={!canExecute}
                            onClick={() => {
                              if (actionId && onExecuteApprovedAction) {
                                onExecuteApprovedAction(actionId);
                              }
                            }}
                          >
                            {loadingAction ? "Recording..." : "Execute approved action"}
                          </CommandButton>
                          {!canOperate && (
                            <span className="text-[12px] leading-4 text-slate-500">
                              Read-only role cannot execute workflow actions.
                            </span>
                          )}
                        </div>
                      </div>
                    )}

                    {actionResult && (
                      <div className="mt-2 rounded-md border border-emerald-900/60 bg-emerald-950/20 p-2 text-[12px] leading-4 text-emerald-200">
                        <div className="font-semibold">{actionResult.status}</div>
                        <div className="mt-0.5">{actionResult.summary}</div>
                        <div className="mt-0.5 text-emerald-300">
                          Target mutated: {actionResult.target_system_mutated ? "yes" : "no"} · external mutated: {actionResult.external_system_mutated ? "yes" : "no"}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {executionError && (
            <div className="rounded-md border border-amber-900/70 bg-amber-950/20 px-2.5 py-2 text-[12px] leading-4 text-amber-300">
              {executionError}
            </div>
          )}

          {(blockers.length > 0 || warnings.length > 0) && (
            <div className="grid gap-2">
              {blockers.length > 0 && (
                <GovernanceList
                  title="Policy blockers"
                  items={blockers}
                  emptyLabel="No blockers were reported."
                  tone="danger"
                />
              )}
              {warnings.length > 0 && (
                <GovernanceList
                  title="Replay warnings"
                  items={warnings}
                  emptyLabel="No warnings were reported."
                  tone="warning"
                />
              )}
            </div>
          )}

          <div className="rounded-md border border-slate-800 bg-slate-900/50 p-2">
            <div className="text-[11px] font-semibold text-slate-500">
              Final recommendation
            </div>
            <p className="mt-1 text-[12px] leading-4 text-slate-300">
              {replay.final_recommendation}
            </p>
          </div>

          <div className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-2 text-[12px] leading-4 text-slate-500">
            {replay.notes.slice(0, 4).join(" ")}
          </div>
        </div>
      </div>
    </div>
  );
}

function CorrelationConsole({
  incident,
  parsedCorrelationSummary,
  matchedPatterns,
  matchedAttackChains,
  relatedCorrelationEvents,
}: {
  incident: IncidentDetail;
  parsedCorrelationSummary: CorrelationSummary | null;
  matchedPatterns: Array<[string, { keywords?: string[]; weight?: number }]>;
  matchedAttackChains: NonNullable<CorrelationSummary["matched_attack_chains"]>;
  relatedCorrelationEvents: NonNullable<CorrelationSummary["related_event_details"]>;
}) {
  const mitreTags = parseMitreTags(incident.mitre);
  const finalScore =
    parsedCorrelationSummary?.final_correlation_score ??
    incident.correlation_score ??
    0;
  const relatedCount = parsedCorrelationSummary?.related_event_details
    ? relatedCorrelationEvents.length
    : parsedCorrelationSummary?.related_events ?? 0;
  const whyIncident = correlationReason(
    incident,
    parsedCorrelationSummary,
    matchedAttackChains,
    matchedPatterns
  );
  const timelineEvents: CorrelationTimelineEvent[] = [
    {
      id: incident.id,
      timestamp: incident.timestamp,
      agent: incident.agent,
      rule: incident.rule,
      level: incident.level,
      risk_score: incident.risk_score,
      status: incident.status,
      correlation_score: incident.correlation_score,
      relationship: "current" as const,
    },
    ...relatedCorrelationEvents.map((event) => ({
      ...event,
      relationship: "related" as const,
    })),
  ]
    .sort((a, b) => {
      const aTime = a.timestamp ? new Date(a.timestamp).getTime() : 0;
      const bTime = b.timestamp ? new Date(b.timestamp).getTime() : 0;
      return aTime - bTime;
    })
    .slice(0, 8);
  const hasStructuredCorrelation = Boolean(parsedCorrelationSummary);

  return (
    <div className="space-y-2.5">
      <div className="rounded-md border border-slate-800 bg-slate-950 px-3 py-2">
        <div className="flex flex-col gap-2 lg:flex-row lg:items-start lg:justify-between">
          <div className="min-w-0">
            <div className="text-[11px] font-semibold text-cyan-300">
              Why this became an incident
            </div>
            <p className="mt-1 text-xs leading-5 text-slate-300">
              {whyIncident}
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap gap-1.5">
            <Badge tone={toneForRisk(finalScore)}>Score {finalScore}</Badge>
            <Badge tone={incident.correlated ? "executive" : "neutral"}>
              {incident.correlated ? "Correlated" : "Single signal"}
            </Badge>
          </div>
        </div>
      </div>

      <div className="grid gap-px overflow-hidden rounded-md border border-slate-800 bg-slate-800 sm:grid-cols-2 xl:grid-cols-5">
        <DenseField label="Correlation type" value={formatCorrelationLabel(incident.correlation_type)} />
        <DenseField label="Attack chain" value={incident.attack_chain ?? "-"} />
        <DenseField label="MITRE" value={mitreTags.length ? mitreTags.join(", ") : "-"} />
        <DenseField label="Related events" value={relatedCount} />
        <DenseField label="Decision score" value={finalScore} />
      </div>

      {!hasStructuredCorrelation && (
        <EmptyState label="No structured correlation payload is available yet. Showing incident-level correlation metadata only." />
      )}

      <div className="grid gap-2 xl:grid-cols-[1.05fr_0.95fr]">
        <div className="rounded-md border border-slate-800 bg-slate-950">
          <div className="border-b border-slate-800 bg-slate-900/70 px-2.5 py-1.5 text-[11px] font-semibold text-slate-300">
            Correlation event sequence
          </div>
          <div className="divide-y divide-slate-800">
            {timelineEvents.length === 0 ? (
              <div className="p-2">
                <EmptyState label="No timeline events available." />
              </div>
            ) : (
              timelineEvents.map((event, index) => (
                <div key={`${event.relationship}-${event.id ?? index}`} className="grid grid-cols-[82px_1fr] gap-2 px-2.5 py-2">
                  <div className="text-[11px] leading-4 text-slate-500">
                    {event.relationship === "current" ? "Current" : "Related"}
                    <div className="mt-0.5 h-full border-l border-slate-800 pl-2 text-slate-600">
                      {index + 1}
                    </div>
                  </div>
                  <div className="min-w-0">
                    <div className="flex items-center justify-between gap-2">
                      {event.id ? (
                        <Link
                          href={`/incidents/${event.id}`}
                          className="text-xs font-semibold text-cyan-300 hover:text-cyan-200"
                        >
                          Incident #{event.id}
                        </Link>
                      ) : (
                        <span className="text-xs font-semibold text-slate-200">
                          Related signal
                        </span>
                      )}
                      <span className="shrink-0 text-[11px] text-slate-500">
                        risk {event.risk_score ?? 0}
                      </span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-500">
                      {shortTimestamp(event.timestamp)}
                    </div>
                    <div className="mt-0.5 line-clamp-2 text-[12px] leading-4 text-slate-300">
                      {event.rule ?? "-"}
                    </div>
                    <div className="mt-1 flex flex-wrap gap-1">
                      <span className="rounded-sm border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[11px] leading-none text-slate-400">
                        {event.agent ?? "unknown host"}
                      </span>
                      <span className="rounded-sm border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[11px] leading-none text-slate-400">
                        level {event.level ?? "-"}
                      </span>
                      <span className="rounded-sm border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[11px] leading-none text-slate-400">
                        corr {event.correlation_score ?? 0}
                      </span>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="grid gap-2">
          <DenseList title="Matched patterns" emptyLabel="No security patterns matched.">
            {matchedPatterns.slice(0, 6).map(([name, pattern]) => (
              <div key={name} className="grid gap-1.5 border-b border-slate-800 px-2.5 py-2 last:border-b-0">
                <div className="flex items-center justify-between gap-2">
                  <div className="truncate text-xs font-semibold text-cyan-300">
                    {formatCorrelationLabel(name)}
                  </div>
                  <span className="min-w-10 text-right text-[12px] text-slate-500">
                    w {pattern.weight ?? 0}
                  </span>
                </div>
                <div className="line-clamp-2 text-[12px] leading-4 text-slate-400">
                  {(pattern.keywords ?? []).join(", ") || "No keywords recorded."}
                </div>
              </div>
            ))}
          </DenseList>

          <DenseList title="Attack chain evidence" emptyLabel="No multi-step attack chain matched.">
            {matchedAttackChains.slice(0, 4).map((chain, index) => (
              <div key={`${chain.name ?? "chain"}-${index}`} className="border-b border-slate-800 px-2.5 py-2 last:border-b-0">
                <div className="flex items-center justify-between gap-2">
                  <div className="truncate text-xs font-semibold text-cyan-300">
                    {chain.name ?? "Unnamed chain"}
                  </div>
                  <span className="min-w-8 text-right text-[12px] text-slate-500">
                    +{chain.score_bonus ?? 0}
                  </span>
                </div>
                <div className="mt-0.5 line-clamp-2 text-[12px] leading-4 text-slate-400">
                  {chain.reason ?? "No explanation available."}
                </div>
                {chain.correlation_type && (
                  <div className="mt-1 text-[11px] text-slate-600">
                    {formatCorrelationLabel(chain.correlation_type)}
                  </div>
                )}
              </div>
            ))}
          </DenseList>
        </div>
      </div>

      <div className="rounded-md border border-slate-800 bg-slate-950">
        <div className="border-b border-slate-800 bg-slate-900/70 px-2.5 py-1.5 text-[11px] font-semibold text-slate-300">
          Related alerts / incidents
        </div>
        {relatedCorrelationEvents.length === 0 ? (
          <div className="p-2">
            <EmptyState label="No related alerts or incidents were recorded in the correlation summary." />
          </div>
        ) : (
          <div className="divide-y divide-slate-800">
            {relatedCorrelationEvents.slice(0, 8).map((event, index) => (
              <div key={`${event.id ?? "related"}-${index}`} className="grid gap-2 px-2.5 py-2 md:grid-cols-[90px_1fr_80px_80px] md:items-center">
                {event.id ? (
                  <Link
                    href={`/incidents/${event.id}`}
                    className="text-xs font-semibold text-cyan-300 hover:text-cyan-200"
                  >
                    #{event.id}
                  </Link>
                ) : (
                  <span className="text-xs font-semibold text-slate-400">
                    related
                  </span>
                )}
                <div className="min-w-0">
                  <div className="truncate text-xs text-slate-300">
                    {event.rule ?? "-"}
                  </div>
                  <div className="mt-0.5 truncate text-[11px] text-slate-500">
                    {event.agent ?? "unknown host"} · {shortTimestamp(event.timestamp)}
                  </div>
                </div>
                <div className="text-[12px] text-slate-400">
                  risk {event.risk_score ?? 0}
                </div>
                <div className="text-[12px] text-slate-400">
                  corr {event.correlation_score ?? 0}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {hasStructuredCorrelation && (
        <div className="grid gap-px overflow-hidden rounded-md border border-slate-800 bg-slate-800 sm:grid-cols-2 lg:grid-cols-4">
          <DenseField label="Base score" value={parsedCorrelationSummary?.base_score ?? 0} />
          <DenseField label="Pattern score" value={parsedCorrelationSummary?.pattern_score ?? 0} />
          <DenseField label="Volume score" value={parsedCorrelationSummary?.volume_score ?? 0} />
          <DenseField label="Chain bonus" value={parsedCorrelationSummary?.chain_bonus ?? 0} />
        </div>
      )}
    </div>
  );
}

function DenseList({
  title,
  emptyLabel,
  children,
}: {
  title: string;
  emptyLabel: string;
  children: ReactNode;
}) {
  const hasChildren = Array.isArray(children)
    ? children.length > 0
    : Boolean(children);

  return (
    <div className="overflow-hidden rounded-md border border-slate-800 bg-slate-950">
      <div className="border-b border-slate-800 bg-slate-900/70 px-2.5 py-1.5 text-[11px] font-semibold text-slate-300">
        {title}
      </div>
      {!hasChildren ? (
        <div className="p-2">
          <EmptyState label={emptyLabel} />
        </div>
      ) : (
        <div className="max-h-56 overflow-auto">{children}</div>
      )}
    </div>
  );
}

function AuditTrail({ auditEvents }: { auditEvents: AuditEvent[] }) {
  if (auditEvents.length === 0) {
    return <p className="text-sm text-slate-500">No audit events recorded yet.</p>;
  }

  return (
    <ul className="max-h-96 divide-y divide-slate-800 overflow-auto">
      {auditEvents.map((event) => (
        <li key={event.id} className="py-3 first:pt-0">
          <div className="flex items-center justify-between gap-3">
            <div className="truncate text-sm font-medium text-slate-200">
              {formatCorrelationLabel(event.event_type)}
            </div>
            <div className="shrink-0 text-right text-xs text-slate-500">
              {formatTimestamp(event.created_at)}
            </div>
          </div>
          <div className="mt-0.5 line-clamp-1 text-xs text-slate-400">
            {event.old_value ?? "-"} → {event.new_value ?? "-"}
            {event.created_by ? ` · ${event.created_by}` : ""}
          </div>
          {event.comment && (
            <p className="mt-1 line-clamp-2 text-xs leading-5 text-slate-400">{event.comment}</p>
          )}
        </li>
      ))}
    </ul>
  );
}

function EvidenceBlock({
  title,
  children,
  defaultOpen = false,
}: {
  title: string;
  children: ReactNode;
  defaultOpen?: boolean;
}) {
  return (
    <details open={defaultOpen} className="rounded-md border border-slate-800 bg-slate-950">
      <summary className="cursor-pointer px-3 py-2 text-[11px] font-semibold text-slate-500 hover:text-cyan-200">
        {title}
      </summary>
      <pre className="max-h-72 overflow-auto whitespace-pre-wrap border-t border-slate-800 p-3 text-xs leading-5 text-slate-300">
        {children}
      </pre>
    </details>
  );
}

function reportId(value: string | number) {
  return String(value).padStart(6, "0");
}


function formatNetworkEvidenceTimestamp(value: string | null) {
  if (!value) return "-";

  try {
    return new Intl.DateTimeFormat("en-GB", {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(new Date(value));
  } catch {
    return value;
  }
}

function NetworkEvidencePanel({
  evidence,
}: {
  evidence: IncidentNetworkEvidence | null;
}) {
  const summary = evidence?.summary;

  return (
    <Panel title="Network evidence" icon={<Network className="h-3.5 w-3.5" />}>
      {!evidence ? (
        <p className="text-xs leading-5 text-slate-500">
          Network telemetry is not available for this incident.
        </p>
      ) : (
        <div className="space-y-3">
          <div className="grid gap-2 sm:grid-cols-3">
            <DenseField label="Related events" value={summary?.total ?? 0} />
            <DenseField label="Window" value={`${evidence.correlation_window_minutes} min`} />
            <DenseField label="Latest source" value="Suricata" />
          </div>

          <div className="grid gap-2 sm:grid-cols-5">
            <DenseField label="Alerts" value={summary?.alert ?? 0} />
            <DenseField label="DNS" value={summary?.dns ?? 0} />
            <DenseField label="HTTP" value={summary?.http ?? 0} />
            <DenseField label="TLS" value={summary?.tls ?? 0} />
            <DenseField label="Flows" value={summary?.flow ?? 0} />
          </div>

          {(evidence.matched_ips.length > 0 || evidence.matched_hostnames.length > 0) && (
            <div className="rounded-sm border border-slate-800 bg-slate-950 p-3">
              <div className="grid gap-3 md:grid-cols-2">
                <div>
                  <p className="text-[11px] font-semibold text-slate-500">
                    Matched IPs
                  </p>
                  <p className="mt-1 break-words font-mono text-xs leading-5 text-slate-300">
                    {evidence.matched_ips.length > 0 ? evidence.matched_ips.join(", ") : "-"}
                  </p>
                </div>

                <div>
                  <p className="text-[11px] font-semibold text-slate-500">
                    Matched hosts
                  </p>
                  <p className="mt-1 break-words font-mono text-xs leading-5 text-slate-300">
                    {evidence.matched_hostnames.length > 0
                      ? evidence.matched_hostnames.join(", ")
                      : "-"}
                  </p>
                </div>
              </div>
            </div>
          )}

          {evidence.items.length === 0 ? (
            <div className="rounded-sm border border-dashed border-slate-800 bg-slate-950 p-3 text-xs leading-5 text-slate-500">
              No related Suricata network telemetry was found in the selected correlation window.
            </div>
          ) : (
            <div className="overflow-x-auto rounded-sm border border-slate-800">
              <table className="min-w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-950 text-[11px] text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Time</th>
                    <th className="px-3 py-2">Type</th>
                    <th className="px-3 py-2">Source</th>
                    <th className="px-3 py-2">Destination</th>
                    <th className="px-3 py-2">Host / SNI</th>
                    <th className="px-3 py-2">Alert</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-900">
                  {evidence.items.slice(0, 8).map((item) => (
                    <tr key={item.id} className="align-top text-slate-300">
                      <td className="px-3 py-2 text-slate-500">
                        {formatNetworkEvidenceTimestamp(item.event_timestamp)}
                      </td>
                      <td className="px-3 py-2 font-mono uppercase text-slate-300">
                        {item.event_type}
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-400">
                        {item.src_ip ?? "-"}
                        {item.src_port ? `:${item.src_port}` : ""}
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-400">
                        {item.dest_ip ?? "-"}
                        {item.dest_port ? `:${item.dest_port}` : ""}
                      </td>
                      <td className="max-w-[220px] truncate px-3 py-2 text-slate-300">
                        {item.hostname ?? item.tls_sni ?? "-"}
                      </td>
                      <td className="max-w-[260px] truncate px-3 py-2 text-slate-400">
                        {item.alert_signature ?? "No IDS alert"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}


function formatDnsEvidenceTimestamp(value: string | null) {
  return formatNetworkEvidenceTimestamp(value);
}

function queryTypeBadgeClasses(type: string | null) {
  const value = (type ?? "").toUpperCase();

  if (value === "A") return "border-emerald-800 bg-emerald-950/30 text-emerald-200";
  if (value === "AAAA") return "border-cyan-800 bg-cyan-950/30 text-cyan-200";
  if (value === "HTTPS") return "border-violet-800 bg-violet-950/30 text-violet-200";
  if (value === "CNAME") return "border-blue-800 bg-blue-950/30 text-blue-200";
  if (value === "TXT") return "border-orange-800 bg-orange-950/30 text-orange-200";

  return "border-slate-700 bg-slate-900 text-slate-300";
}

function DnsEvidencePanel({
  evidence,
}: {
  evidence: IncidentDnsEvidence | null;
}) {
  return (
    <Panel title="DNS context" icon={<Globe2 className="h-3.5 w-3.5" />}>
      {!evidence ? (
        <p className="text-xs leading-5 text-slate-500">
          Contextual DNS telemetry is not available for this incident.
        </p>
      ) : (
        <div className="space-y-3">
          <div className="rounded-sm border border-cyan-900/60 bg-cyan-950/20 p-3 text-xs leading-5 text-cyan-100/90">
            DNS telemetry is matched by host and selected time window only. It provides contextual
            investigation data and does not imply causal correlation with this incident.
          </div>

          <div className="grid gap-2 sm:grid-cols-3">
            <DenseField label="DNS observations" value={evidence.summary.total} />
            <DenseField label="Unique domains" value={evidence.summary.unique_domains} />
            <DenseField label="Window" value={`±${evidence.window_minutes} min`} />
          </div>

          <div className="rounded-sm border border-slate-800 bg-slate-950 p-3">
            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <p className="text-[11px] font-semibold text-slate-500">
                  Matched agents
                </p>
                <p className="mt-1 break-words font-mono text-xs leading-5 text-slate-300">
                  {evidence.matched_agents.length > 0 ? evidence.matched_agents.join(", ") : "-"}
                </p>
              </div>

              <div>
                <p className="text-[11px] font-semibold text-slate-500">
                  Matched client IPs
                </p>
                <p className="mt-1 break-words font-mono text-xs leading-5 text-slate-300">
                  {evidence.matched_client_ips.length > 0 ? evidence.matched_client_ips.join(", ") : "-"}
                </p>
              </div>
            </div>

            <p className="mt-2 text-[11px] text-slate-500">
              {evidence.reason.replaceAll("_", " ")}
            </p>
          </div>

          {evidence.summary.query_types.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {evidence.summary.query_types.map((item) => (
                <span
                  key={item.query_type ?? "unknown"}
                  className={`inline-flex h-5 items-center gap-1 rounded-sm border px-1.5 text-[11px] font-medium uppercase leading-none tracking-wide ${queryTypeBadgeClasses(item.query_type)}`}
                >
                  {item.query_type ?? "UNKNOWN"}
                  <span className="font-mono text-[11px] opacity-80">{item.count}</span>
                </span>
              ))}
            </div>
          )}

          {!evidence.available || evidence.items.length === 0 ? (
            <div className="rounded-sm border border-dashed border-slate-800 bg-slate-950 p-3 text-xs leading-5 text-slate-500">
              No contextual DNS telemetry was found for this host in the selected time window.
            </div>
          ) : (
            <div className="overflow-x-auto rounded-sm border border-slate-800">
              <table className="min-w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-950 text-[11px] text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Time</th>
                    <th className="px-3 py-2">Type</th>
                    <th className="px-3 py-2">Query</th>
                    <th className="px-3 py-2">Client</th>
                    <th className="px-3 py-2">Resolver</th>
                    <th className="px-3 py-2">Source</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-900">
                  {evidence.items.slice(0, 8).map((item) => (
                    <tr key={item.id} className="align-top text-slate-300">
                      <td className="px-3 py-2 text-slate-500">
                        {formatDnsEvidenceTimestamp(item.event_timestamp)}
                      </td>
                      <td className="px-3 py-2">
                        <span className={`inline-flex h-5 items-center rounded-sm border px-1.5 text-[11px] font-medium uppercase leading-none tracking-wide ${queryTypeBadgeClasses(item.query_type)}`}>
                          {item.query_type ?? "UNKNOWN"}
                        </span>
                      </td>
                      <td className="max-w-[280px] truncate px-3 py-2 font-mono text-cyan-100">
                        {item.query_name ?? "-"}
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-400">
                        {item.client_ip ?? item.agent_name ?? "-"}
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-400">
                        {item.resolver_ip ?? "-"}
                      </td>
                      <td className="max-w-[180px] truncate px-3 py-2 text-slate-400">
                        {item.source ?? item.collector ?? "-"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}

function CompactDisclosure({
  title,
  description,
  icon,
  children,
  open = false,
  onOpenChange,
}: {
  title: string;
  description?: string;
  icon?: ReactNode;
  children: ReactNode;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
}) {
  const [isOpen, setIsOpen] = useState(open);

  return (
    <details
      open={isOpen}
      onToggle={(event) => {
        const next = event.currentTarget.open;
        setIsOpen(next);
        onOpenChange?.(next);
      }}
      className={cx(SOC_CONTROL_CLASSES.section, "min-w-0 overflow-hidden")}
    >
      <summary
        className={cx(
          "cursor-pointer list-none px-5 py-4 hover:bg-slate-800/40 [&::-webkit-details-marker]:hidden",
          SOC_CONTROL_CLASSES.focus
        )}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-base font-semibold tracking-tight text-slate-100">
              {icon && <span className="text-slate-400">{icon}</span>}
              <span>{title}</span>
            </div>
            {description && (
              <p className="mt-0.5 text-sm leading-5 text-slate-400">{description}</p>
            )}
          </div>
          <ChevronDown
            aria-hidden="true"
            className={cx(
              "mt-1 h-4 w-4 shrink-0 text-slate-400 transition-transform",
              isOpen && "rotate-180"
            )}
          />
        </div>
      </summary>
      <div className="border-t border-slate-800 p-5">{children}</div>
    </details>
  );
}

function AsyncLine({
  loading,
  error,
  ready,
}: {
  loading?: boolean;
  error?: string | null;
  ready?: boolean;
}) {
  if (loading) {
    return (
      <span className="inline-flex items-center gap-1 text-cyan-300">
        <RefreshCw className="h-3 w-3 animate-spin" />
        loading
      </span>
    );
  }

  if (error) return <span className="text-amber-300">unavailable</span>;
  if (ready) return <span className="text-emerald-300">available</span>;
  return <span className="text-slate-500">pending</span>;
}

type IncidentTabId = "overview" | "ai" | "evidence" | "graph" | "response" | "activity" | "raw";

const INCIDENT_TAB_IDS: readonly IncidentTabId[] = [
  "overview",
  "ai",
  "evidence",
  "graph",
  "response",
  "activity",
  "raw",
];

const INCIDENT_TABS_ID_PREFIX = "incident";
const INCIDENT_ASSISTANT_ANCHOR = "incident-assistant";
const LLM_BRIEF_SOURCES = new Set(["local_ai", "external_ai"]);

function isIncidentTab(value: string): value is IncidentTabId {
  return (INCIDENT_TAB_IDS as readonly string[]).includes(value);
}

function relativeTime(value: string | null | undefined) {
  if (!value) return "";

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";

  const minutes = Math.max(Math.round((Date.now() - date.getTime()) / 60_000), 0);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;

  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} h ago`;

  return `${Math.round(hours / 24)} days ago`;
}

function generatedBrief(aiBrief: IncidentAiBriefPreview | null | undefined) {
  return aiBrief && LLM_BRIEF_SOURCES.has(aiBrief.source ?? "") ? aiBrief.brief ?? null : null;
}

function briefSourceLabel(source: string | null | undefined) {
  if (source === "local_ai") return "Local AI";
  if (source === "external_ai") return "External AI";
  if (source === "deterministic_fallback") return "Rule-based fallback (AI unavailable)";
  if (source === "deterministic_preview") return "Rule-based preview";
  return source || "Unknown";
}

function recommendedChecks(
  incident: IncidentDetail,
  aiBrief: IncidentAiBriefPreview | null | undefined,
): string[] {
  const generated = generatedBrief(aiBrief);
  const fromBrief = (generated?.recommended_checks ?? [])
    .map((check) => check.title?.trim() ?? "")
    .filter(Boolean);
  if (fromBrief.length) return fromBrief;

  const triage = parseAiAnalysisSections(incident.ai_analysis);
  return findAiSection(triage, "recommended checks", "recommended check")?.bullets ?? [];
}

type IncidentFact = { label: string; value: ReactNode; mono?: boolean };

function FactList({ facts }: { facts: IncidentFact[] }) {
  return (
    <dl className="divide-y divide-slate-800">
      {facts.map((fact) => (
        <div
          key={fact.label}
          className="grid grid-cols-[8.5rem_minmax(0,1fr)] gap-3 py-2 first:pt-0 last:pb-0"
        >
          <dt className="text-sm text-slate-500">{fact.label}</dt>
          <dd
            className={cx(
              "min-w-0 break-words text-sm text-slate-200",
              fact.mono && "font-mono text-[13px]"
            )}
          >
            {fact.value}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function TextLinkButton({ children, onClick }: { children: ReactNode; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cx(
        "rounded-sm text-sm font-medium text-cyan-400 hover:text-cyan-300",
        SOC_CONTROL_CLASSES.focus
      )}
    >
      {children}
    </button>
  );
}

function AiSectionList({ sections }: { sections: AiAnalysisSection[] }) {
  return (
    <div className="space-y-5">
      {sections.map((section, index) => (
        <div key={`${section.title}-${index}`}>
          <h3 className="text-sm font-semibold text-slate-100">{section.title}</h3>
          {section.paragraphs.map((paragraph, paragraphIndex) => (
            <p key={paragraphIndex} className="mt-1.5 text-sm leading-6 text-slate-300">
              {paragraph}
            </p>
          ))}
          {section.bullets.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-sm leading-6 text-slate-300 marker:text-slate-600">
              {section.bullets.map((bullet, bulletIndex) => (
                <li key={bulletIndex}>{bullet}</li>
              ))}
            </ul>
          )}
        </div>
      ))}
    </div>
  );
}

function IncidentAiAssessment({
  incident,
  aiBrief,
  aiBriefLoading,
  aiBriefGenerating,
  aiBriefError,
  canOperate,
  onGenerateAiBrief,
  onOpenAnalysis,
  onAskAssistant,
}: {
  incident: IncidentDetail;
  aiBrief?: IncidentAiBriefPreview | null;
  aiBriefLoading?: boolean;
  aiBriefGenerating?: boolean;
  aiBriefError?: string | null;
  canOperate: boolean;
  onGenerateAiBrief: () => void;
  onOpenAnalysis: () => void;
  onAskAssistant: () => void;
}) {
  const triage = parseAiAnalysisSections(incident.ai_analysis);
  const generated = generatedBrief(aiBrief);
  const preview = aiBrief?.brief ?? null;
  const summary =
    generated?.situation_summary?.trim() ||
    generated?.executive_summary?.trim() ||
    sectionText(findAiSection(triage, "executive summary")) ||
    preview?.executive_summary?.trim() ||
    "";
  const severity = firstSentence(findAiSection(triage, "actual severity")?.paragraphs[0]);
  const checks = recommendedChecks(incident, aiBrief);
  const decision = assessmentDecision(incident);
  const nextStep =
    generated?.primary_recommendation?.title?.trim() ||
    checks[0] ||
    preview?.primary_recommendation?.title?.trim() ||
    decision;
  const model = aiBrief?.provider_metadata?.model;
  const sourceLabel = generated
    ? `${briefSourceLabel(aiBrief?.source)} brief${model ? ` · ${model}` : ""}`
    : incident.ai_analysis?.trim()
      ? "AI triage when the alert arrived"
      : preview
        ? "Rule-based preview"
        : "";
  const waitingForSummary = !summary && (aiBriefLoading || aiBriefGenerating);

  return (
    <section
      aria-labelledby="incident-ai-assessment-heading"
      className="rounded-xl border border-cyan-500/25 bg-cyan-500/[0.06] p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          <Sparkles aria-hidden="true" className="h-4 w-4 text-cyan-400" />
          <h2
            id="incident-ai-assessment-heading"
            className="text-base font-semibold tracking-tight text-slate-100"
          >
            AI assessment
          </h2>
          {sourceLabel && <span className="text-sm text-slate-500">{sourceLabel}</span>}
        </div>
        <EnterpriseBadge tone={toneForRisk(incident.risk_score)} size="compact">
          {decision}
        </EnterpriseBadge>
      </div>

      {waitingForSummary ? (
        <div className="mt-3 space-y-2" aria-busy="true" aria-label="Loading AI assessment">
          <div className="h-4 w-11/12 animate-pulse rounded bg-slate-800/70" />
          <div className="h-4 w-3/4 animate-pulse rounded bg-slate-800/70" />
        </div>
      ) : (
        <p className="mt-3 max-w-5xl text-sm leading-6 text-slate-200">
          {summary || "No AI assessment is available for this incident yet."}
        </p>
      )}

      <div className={cx("mt-4 grid gap-3", severity && "md:grid-cols-2")}>
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2.5">
          <div className="text-xs font-medium text-slate-500">Suggested next step</div>
          <div className="mt-1 text-sm font-medium text-slate-100">{nextStep}</div>
        </div>
        {severity && (
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2.5">
            <div className="text-xs font-medium text-slate-500">Assessed severity</div>
            <div className="mt-1 text-sm text-slate-200">{severity}</div>
          </div>
        )}
      </div>

      {aiBriefError && (
        <p className="mt-3 text-sm text-amber-300" role="status">
          The AI brief service is unavailable: {aiBriefError}
        </p>
      )}

      <div className="mt-4 flex flex-wrap items-center gap-2">
        <EnterpriseButton tone="secondary" size="xs" onClick={onOpenAnalysis}>
          Full analysis
        </EnterpriseButton>
        {canOperate && (
          <EnterpriseButton
            tone="ghost"
            size="xs"
            onClick={onAskAssistant}
            icon={<MessageSquare aria-hidden="true" className="h-3.5 w-3.5" />}
          >
            Ask the assistant
          </EnterpriseButton>
        )}
        {canOperate && (
          <EnterpriseButton
            tone="ghost"
            size="xs"
            disabled={aiBriefGenerating}
            onClick={onGenerateAiBrief}
            icon={
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 ${aiBriefGenerating ? "animate-spin" : ""}`}
              />
            }
          >
            {aiBriefGenerating
              ? "Generating AI brief..."
              : generated
                ? "Regenerate AI brief"
                : "Generate AI brief"}
          </EnterpriseButton>
        )}
      </div>
    </section>
  );
}

function IncidentOverviewTab({
  incident,
  aiBrief,
  canOperate,
  parsedCorrelationSummary,
  matchedPatterns,
  matchedAttackChains,
  relatedCorrelationEvents,
  playbookRecommendations,
  playbookRecommendationsLoading,
  onSelectTab,
}: {
  incident: IncidentDetail;
  aiBrief?: IncidentAiBriefPreview | null;
  canOperate: boolean;
  parsedCorrelationSummary?: CorrelationSummary | null;
  matchedPatterns: Array<[string, { keywords?: string[]; weight?: number }]>;
  matchedAttackChains: NonNullable<CorrelationSummary["matched_attack_chains"]>;
  relatedCorrelationEvents: NonNullable<CorrelationSummary["related_event_details"]>;
  playbookRecommendations?: RecommendedPlaybooksResponse | null;
  playbookRecommendationsLoading?: boolean;
  onSelectTab: (tab: IncidentTabId) => void;
}) {
  const whyIncident = correlationReason(
    incident,
    parsedCorrelationSummary ?? null,
    matchedAttackChains,
    matchedPatterns
  );
  const related = relatedCorrelationEvents;
  const windowMinutes = parsedCorrelationSummary?.window_minutes;
  const mitreTags = parseMitreTags(incident.mitre);
  const entities = aiBrief?.brief?.extracted_entities ?? null;
  const users = [...(entities?.users ?? []), ...(entities?.accounts ?? [])];
  const ips = entities?.ips ?? [];
  const checks = recommendedChecks(incident, aiBrief).slice(0, 5);
  const topPlaybook = playbookRecommendations?.recommendations?.[0] ?? null;
  const correlationScore =
    parsedCorrelationSummary?.final_correlation_score ?? incident.correlation_score;

  const facts: IncidentFact[] = [
    { label: "Rule", value: incident.rule ?? "-" },
    { label: "Wazuh level", value: incident.level ?? "-", mono: true },
    {
      label: "Host",
      value: incident.agent ? (
        <Link
          href={`/incidents?host=${encodeURIComponent(incident.agent)}`}
          className="text-cyan-400 hover:text-cyan-300"
        >
          {incident.agent}
        </Link>
      ) : (
        "unknown"
      ),
      mono: true,
    },
    ...(users.length ? [{ label: "User", value: users.slice(0, 3).join(", "), mono: true }] : []),
    ...(ips.length ? [{ label: "IP address", value: ips.slice(0, 3).join(", "), mono: true }] : []),
    {
      label: "Detected",
      value: incident.timestamp_local ?? formatTimestamp(incident.timestamp),
    },
    {
      label: "Priority",
      value: formatCorrelationLabel(incident.recommended_priority),
    },
    {
      label: "Correlation",
      value: incident.correlated
        ? `${formatCorrelationLabel(incident.correlation_type)}${
            typeof correlationScore === "number" ? ` · score ${correlationScore}` : ""
          }`
        : "Single signal",
    },
    ...(incident.attack_chain ? [{ label: "Attack chain", value: incident.attack_chain }] : []),
    ...(mitreTags.length ? [{ label: "MITRE", value: mitreTags.join(", "), mono: true }] : []),
  ];

  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
      <div className="min-w-0 space-y-5">
        <EnterpriseSection title="What happened" description="Key events for this incident, in time order.">
          <IncidentKeyEvents incidentId={incident.id} onShowAll={() => onSelectTab("evidence")} />
        </EnterpriseSection>

        <EnterpriseSection title="Why it became an incident">
          <p className="text-sm leading-6 text-slate-300">{whyIncident}</p>

          <h3 className="mt-5 text-sm font-semibold text-slate-100">
            Correlated incidents
            {windowMinutes ? (
              <span className="ml-2 font-normal text-slate-500">
                same host, {windowMinutes} min window
              </span>
            ) : null}
          </h3>
          {related.length === 0 ? (
            <p className="mt-1.5 text-sm text-slate-500">
              No other incidents were correlated with this one.
            </p>
          ) : (
            <ul className="mt-2 divide-y divide-slate-800">
              {related.slice(0, 5).map((event, index) => (
                <li
                  key={`${event.id ?? "related"}-${index}`}
                  className="grid grid-cols-[4.5rem_minmax(0,1fr)_auto] items-center gap-3 py-2"
                >
                  {event.id ? (
                    <Link
                      href={`/incidents/${event.id}`}
                      className="font-mono text-sm text-cyan-400 hover:text-cyan-300"
                    >
                      #{event.id}
                    </Link>
                  ) : (
                    <span className="text-sm text-slate-500">related</span>
                  )}
                  <span className="truncate text-sm text-slate-300">{event.rule ?? "-"}</span>
                  <span className="text-xs text-slate-500">{relativeTime(event.timestamp)}</span>
                </li>
              ))}
            </ul>
          )}

          <div className="mt-4">
            <TextLinkButton onClick={() => onSelectTab("evidence")}>
              Correlation details and evidence
            </TextLinkButton>
          </div>
        </EnterpriseSection>
      </div>

      <div className="min-w-0 space-y-5">
        <EnterpriseSection title="Key facts">
          <FactList facts={facts} />
        </EnterpriseSection>

        {checks.length > 0 && (
          <EnterpriseSection title="Recommended checks" description="Suggested by the AI. Verify before acting.">
            <ul className="list-disc space-y-1.5 pl-5 text-sm leading-6 text-slate-300 marker:text-slate-600">
              {checks.map((check, index) => (
                <li key={index}>{check}</li>
              ))}
            </ul>
          </EnterpriseSection>
        )}

        {canOperate && (
          <EnterpriseSection title="Recommended playbook">
            {playbookRecommendationsLoading ? (
              <div className="h-12 animate-pulse rounded-md bg-slate-800/60" aria-label="Loading playbooks" />
            ) : topPlaybook ? (
              <div>
                <div className="text-sm font-medium text-slate-100">
                  {topPlaybook.title || topPlaybook.source}
                </div>
                <p className="mt-1 line-clamp-3 text-sm leading-6 text-slate-400">
                  {topPlaybook.operational_use ||
                    topPlaybook.why_suggested?.[0] ||
                    topPlaybook.excerpt}
                </p>
              </div>
            ) : (
              <p className="text-sm text-slate-500">No playbook has been matched yet.</p>
            )}
            <div className="mt-3">
              <TextLinkButton onClick={() => onSelectTab("response")}>
                {topPlaybook ? "Review in Response" : "Find playbooks in Response"}
              </TextLinkButton>
            </div>
          </EnterpriseSection>
        )}
      </div>
    </div>
  );
}

function IncidentAiTab({
  incident,
  aiBrief,
  aiBriefLoading,
  aiBriefGenerating,
  aiBriefError,
  canOperate,
  currentUser,
  onGenerateAiBrief,
}: {
  incident: IncidentDetail;
  aiBrief?: IncidentAiBriefPreview | null;
  aiBriefLoading?: boolean;
  aiBriefGenerating?: boolean;
  aiBriefError?: string | null;
  canOperate: boolean;
  currentUser: AuthUser | null;
  onGenerateAiBrief: () => void;
}) {
  const triage = parseAiAnalysisSections(incident.ai_analysis);
  const generated = generatedBrief(aiBrief);
  const brief = aiBrief?.brief ?? null;
  const metadata = aiBrief?.provider_metadata ?? null;
  const provenance: IncidentFact[] = aiBrief
    ? [
        { label: "Source", value: briefSourceLabel(aiBrief.source) },
        ...(aiBrief.generated_at
          ? [{ label: "Generated", value: formatTimestamp(aiBrief.generated_at) }]
          : []),
        ...(typeof brief?.confidence === "number"
          ? [{ label: "Confidence", value: `${brief.confidence}%` }]
          : []),
        ...(metadata
          ? [
              { label: "Model", value: metadata.model || "unknown", mono: true },
              { label: "Profile", value: metadata.llm_profile || "unknown" },
              {
                label: "Latency",
                value:
                  typeof metadata.llm_latency_ms === "number"
                    ? `${metadata.llm_latency_ms} ms`
                    : "unknown",
              },
              {
                label: "Fallback",
                value:
                  typeof metadata.llm_fallback_used === "boolean"
                    ? metadata.llm_fallback_used
                      ? "used"
                      : "not used"
                    : "unknown",
              },
              { label: "External AI", value: metadata.used_external_provider ? "yes" : "no" },
              {
                label: "Redaction",
                value: metadata.redaction_applied
                  ? metadata.redaction_mode || "applied"
                  : "not applied",
              },
            ]
          : []),
      ]
    : [];

  return (
    <div className="space-y-5">
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="min-w-0 space-y-5">
          {generated && (
            <EnterpriseSection
              title="AI brief"
              description="Generated on request from the incident evidence. Advisory only."
            >
              <div className="space-y-4">
                {generated.situation_summary && (
                  <p className="text-sm leading-6 text-slate-200">{generated.situation_summary}</p>
                )}
                {generated.risk_rationale && (
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">Why this risk</h3>
                    <p className="mt-1.5 text-sm leading-6 text-slate-300">{generated.risk_rationale}</p>
                  </div>
                )}
                {(generated.recommended_checks?.length ?? 0) > 0 && (
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">Recommended checks</h3>
                    <ul className="mt-2 list-disc space-y-1 pl-5 text-sm leading-6 text-slate-300 marker:text-slate-600">
                      {generated.recommended_checks?.map((check, index) => (
                        <li key={index}>
                          {check.title}
                          {check.reason ? <span className="text-slate-500"> — {check.reason}</span> : null}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {(generated.recommended_actions?.length ?? 0) > 0 && (
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">Recommended actions</h3>
                    <ul className="mt-2 list-disc space-y-1 pl-5 text-sm leading-6 text-slate-300 marker:text-slate-600">
                      {generated.recommended_actions?.map((action, index) => (
                        <li key={index}>
                          {action.action}
                          {action.reason ? <span className="text-slate-500"> — {action.reason}</span> : null}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </EnterpriseSection>
          )}

          <EnterpriseSection
            title="Triage analysis"
            description="Written by the AI model when the alert arrived. Advisory only: verify it against the evidence."
          >
            {triage.length > 0 ? (
              <AiSectionList sections={triage} />
            ) : (
              <p className="text-sm text-slate-500">No triage analysis was stored for this incident.</p>
            )}
          </EnterpriseSection>
        </div>

        <div className="min-w-0 space-y-5">
          <EnterpriseSection
            title="AI brief"
            description={
              generated
                ? "Generated for this session. Generate again to refresh it."
                : "The page shows a rule-based preview. Generate a brief to ask the AI model."
            }
          >
            <div className="text-sm text-slate-400">
              Status:{" "}
              <AsyncLine
                loading={aiBriefLoading || aiBriefGenerating}
                error={aiBriefError}
                ready={Boolean(aiBrief)}
              />
            </div>
            {aiBriefError && (
              <p className="mt-2 text-sm text-amber-300" role="status">
                AI brief unavailable: {aiBriefError}
              </p>
            )}
            {canOperate && (
              <div className="mt-3">
                <EnterpriseButton
                  tone="secondary"
                  size="xs"
                  disabled={aiBriefGenerating}
                  onClick={onGenerateAiBrief}
                  icon={
                    <RefreshCw
                      aria-hidden="true"
                      className={`h-3.5 w-3.5 ${aiBriefGenerating ? "animate-spin" : ""}`}
                    />
                  }
                >
                  {generated ? "Regenerate AI brief" : "Generate AI brief"}
                </EnterpriseButton>
              </div>
            )}
            {provenance.length > 0 && (
              <div className="mt-4 border-t border-slate-800 pt-4">
                <FactList facts={provenance} />
              </div>
            )}
          </EnterpriseSection>

          {(brief?.limitations?.length ?? 0) > 0 && (
            <EnterpriseSection title="Limitations">
              <ul className="list-disc space-y-1.5 pl-5 text-sm leading-6 text-slate-400 marker:text-slate-600">
                {brief?.limitations?.slice(0, 6).map((item, index) => (
                  <li key={index}>{item}</li>
                ))}
              </ul>
            </EnterpriseSection>
          )}
        </div>
      </div>

      <div id={INCIDENT_ASSISTANT_ANCHOR} className="scroll-mt-6">
        <ContextualAssistantPanel
          scope="incident"
          targetId={incident.id}
          targetLabel={`Incident #${incident.id}`}
          userRole={currentUser?.role}
        />
      </div>
    </div>
  );
}

function IncidentWorkspace({
  incident,
  auditEvents,
  notes,
  noteDraft,
  savingNote,
  canOperate,
  isViewer,
  currentUser,
  aiBrief,
  aiBriefLoading,
  aiBriefError,
  aiBriefGenerating,
  playbookRecommendations,
  playbookRecommendationsLoading,
  playbookRecommendationsError,
  playbookGenerationStatus,
  remediationPlan,
  remediationLoading,
  remediationError,
  remediationGenerationStatus,
  remediationDryRun,
  remediationDryRunLoading,
  remediationDryRunError,
  rollbackReadiness,
  rollbackReadinessLoading,
  rollbackReadinessError,
  remediationAuditTrail,
  remediationAuditTrailLoading,
  remediationAuditTrailError,
  remediationReplay,
  remediationReplayLoading,
  remediationReplayError,
  controlledExecutionResult,
  controlledExecutionLoadingActionId,
  controlledExecutionError,
  networkEvidence,
  dnsEvidence,
  parsedCorrelationSummary,
  matchedPatterns,
  matchedAttackChains,
  relatedCorrelationEvents,
  rawAlert,
  correlationSummary,
  onGenerateAiBrief,
  onGeneratePlaybookRecommendations,
  onGenerateRemediationAnalysis,
  onNoteDraftChange,
  onAddNote,
  onExecuteApprovedAction,
  onGovernedRemediationChanged,
  onRequestRemediationDetails,
}: {
  incident: IncidentDetail;
  auditEvents: AuditEvent[];
  notes: IncidentNote[];
  noteDraft: string;
  savingNote: boolean;
  canOperate: boolean;
  isViewer: boolean;
  currentUser: AuthUser | null;
  aiBrief?: IncidentAiBriefPreview | null;
  aiBriefLoading?: boolean;
  aiBriefError?: string | null;
  aiBriefGenerating?: boolean;
  playbookRecommendations?: RecommendedPlaybooksResponse | null;
  playbookRecommendationsLoading?: boolean;
  playbookRecommendationsError?: string | null;
  playbookGenerationStatus: AiGenerationStatus;
  remediationPlan?: RemediationPlanPreview | null;
  remediationLoading?: boolean;
  remediationError?: string | null;
  remediationGenerationStatus: AiGenerationStatus;
  remediationDryRun?: RemediationDryRunPreview | null;
  remediationDryRunLoading?: boolean;
  remediationDryRunError?: string | null;
  rollbackReadiness?: RemediationRollbackReadinessPreview | null;
  rollbackReadinessLoading?: boolean;
  rollbackReadinessError?: string | null;
  remediationAuditTrail?: RemediationAuditTrailPreview | null;
  remediationAuditTrailLoading?: boolean;
  remediationAuditTrailError?: string | null;
  remediationReplay?: RemediationReplayPreview | null;
  remediationReplayLoading?: boolean;
  remediationReplayError?: string | null;
  controlledExecutionResult?: ControlledSoarExecutionResult | null;
  controlledExecutionLoadingActionId?: string | null;
  controlledExecutionError?: string | null;
  networkEvidence?: IncidentNetworkEvidence | null;
  dnsEvidence?: IncidentDnsEvidence | null;
  parsedCorrelationSummary?: CorrelationSummary | null;
  matchedPatterns: Array<[string, { keywords?: string[]; weight?: number }]>;
  matchedAttackChains: NonNullable<CorrelationSummary["matched_attack_chains"]>;
  relatedCorrelationEvents: NonNullable<CorrelationSummary["related_event_details"]>;
  rawAlert: string;
  correlationSummary: string;
  onGenerateAiBrief: () => void;
  onGeneratePlaybookRecommendations: () => void;
  onGenerateRemediationAnalysis: () => void;
  onNoteDraftChange: (value: string) => void;
  onAddNote: () => void;
  onExecuteApprovedAction: (actionId: string) => void;
  onGovernedRemediationChanged: () => void;
  onRequestRemediationDetails: () => void;
}) {
  const [tab, setTab] = useState<IncidentTabId>("overview");

  useEffect(() => {
    const timer = window.setTimeout(() => {
      const fromHash = window.location.hash.replace("#", "");
      if (isIncidentTab(fromHash)) setTab(fromHash);
    }, 0);

    return () => window.clearTimeout(timer);
  }, []);

  const selectTab = useCallback((next: string) => {
    if (!isIncidentTab(next)) return;
    setTab(next);
    const url = `${window.location.pathname}${window.location.search}${
      next === "overview" ? "" : `#${next}`
    }`;
    window.history.replaceState(window.history.state, "", url);
  }, []);

  const askAssistant = useCallback(() => {
    selectTab("ai");
    window.setTimeout(() => {
      const anchor = document.getElementById(INCIDENT_ASSISTANT_ANCHOR);
      anchor?.scrollIntoView({ behavior: "smooth", block: "start" });
      anchor?.querySelector<HTMLElement>("textarea, input")?.focus({ preventScroll: true });
    }, 50);
  }, [selectTab]);

  const analysis = (incident.ai_analysis ?? "").trim();
  const sections = analysis ? parseAiAnalysis(analysis) : [];
  const brief = aiBrief?.brief;
  const planObjective =
    remediationPlan?.plan?.remediation_objective ??
    remediationPlan?.plan?.summary ??
    remediationPlan?.plan?.executive_summary ??
    "No remediation plan is available yet.";
  const supportedAction = remediationReplay?.proposed_actions.find(
    (action) =>
      action.controlled_execution_supported &&
      action.action_id &&
      !["BLOCKED", "FORBIDDEN"].includes((action.policy_gate_status ?? "").toUpperCase()) &&
      !["BLOCKED", "NOT_READY", "MISSING"].includes((action.rollback_status ?? "").toUpperCase()),
  );
  const controlledResultForAction =
    supportedAction && controlledExecutionResult?.action_id === supportedAction.action_id
      ? controlledExecutionResult
      : null;
  const governedRecommendations: GovernedRemediationRecommendation[] = [
    ...(remediationPlan?.plan?.recommended_actions ?? []).map((action) => ({
      title: action.title || action.description || "AI recommended remediation action",
      description: action.description || action.evidence_basis?.join("; ") || null,
      action_type: action.action_type || null,
      risk_level: action.risk_level || null,
      reason: action.evidence_basis?.join("; ") || "Recommended by remediation intelligence.",
    })),
    ...(brief?.recommended_actions ?? []).map((action) => ({
      title: action.action || "AI recommended action",
      description: action.reason || null,
      risk_level: action.risk || null,
      reason: action.reason || "Recommended by AI Situation Brief.",
    })),
  ].filter((item) => item.title);

  const evidenceCount =
    (networkEvidence?.summary.total ?? 0) + (dnsEvidence?.summary.total ?? 0);
  const tabs: EnterpriseTabItem[] = [
    { id: "overview", label: "Overview" },
    { id: "ai", label: "AI analysis" },
    { id: "evidence", label: "Evidence", count: evidenceCount },
    { id: "graph", label: "Graph" },
    { id: "response", label: "Response", count: governedRecommendations.length },
    { id: "activity", label: "Activity", count: notes.length + auditEvents.length },
    { id: "raw", label: "Raw data" },
  ];

  return (
    <div className="space-y-6">
      <IncidentAiAssessment
        incident={incident}
        aiBrief={aiBrief}
        aiBriefLoading={aiBriefLoading}
        aiBriefGenerating={aiBriefGenerating}
        aiBriefError={aiBriefError}
        canOperate={canOperate}
        onGenerateAiBrief={onGenerateAiBrief}
        onOpenAnalysis={() => selectTab("ai")}
        onAskAssistant={askAssistant}
      />

      <div>
        <EnterpriseTabs
          items={tabs}
          value={tab}
          onChange={selectTab}
          label="Incident views"
          idPrefix={INCIDENT_TABS_ID_PREFIX}
        />

        <EnterpriseTabPanel idPrefix={INCIDENT_TABS_ID_PREFIX} id={tab} className="pt-5">
          {tab === "overview" && (
            <IncidentOverviewTab
              incident={incident}
              aiBrief={aiBrief}
              canOperate={canOperate}
              parsedCorrelationSummary={parsedCorrelationSummary}
              matchedPatterns={matchedPatterns}
              matchedAttackChains={matchedAttackChains}
              relatedCorrelationEvents={relatedCorrelationEvents}
              playbookRecommendations={playbookRecommendations}
              playbookRecommendationsLoading={playbookRecommendationsLoading}
              onSelectTab={selectTab}
            />
          )}

          {tab === "ai" && (
            <IncidentAiTab
              incident={incident}
              aiBrief={aiBrief}
              aiBriefLoading={aiBriefLoading}
              aiBriefGenerating={aiBriefGenerating}
              aiBriefError={aiBriefError}
              canOperate={canOperate}
              currentUser={currentUser}
              onGenerateAiBrief={onGenerateAiBrief}
            />
          )}

          {tab === "evidence" && (
            <div className="space-y-5">
              <EnterpriseSection
                title="Timeline"
                description="Incident, telemetry, AI, case and analyst activity from linked records."
              >
                <IncidentTimeline incidentId={incident.id} embedded />
              </EnterpriseSection>

              <EnterpriseSection
                title="Correlation"
                description="Why the correlation engine raised this incident, matched patterns and related alerts."
              >
                <CorrelationConsole
                  incident={incident}
                  parsedCorrelationSummary={parsedCorrelationSummary ?? null}
                  matchedPatterns={matchedPatterns}
                  matchedAttackChains={matchedAttackChains}
                  relatedCorrelationEvents={relatedCorrelationEvents}
                />
              </EnterpriseSection>

              <div className="grid gap-5 xl:grid-cols-2">
                <NetworkEvidencePanel evidence={networkEvidence ?? null} />
                <DnsEvidencePanel evidence={dnsEvidence ?? null} />
              </div>
            </div>
          )}

          {tab === "graph" && (
            <EnterpriseSection
              title="Investigation graph"
              description="Read-only relationships between incidents, cases, alerts, entities, timeline and AI context."
            >
              <InvestigationGraph scope="incident" scopeId={incident.id} />
            </EnterpriseSection>
          )}

          {tab === "response" && (
            <div className="space-y-5">
              <EnterpriseSection
                title="Response plan"
                description={planObjective}
                actions={
                  canOperate ? (
                    <EnterpriseButton
                      tone="secondary"
                      size="xs"
                      disabled={
                        remediationLoading ||
                        remediationGenerationStatus === "queued" ||
                        remediationGenerationStatus === "running"
                      }
                      onClick={onGenerateRemediationAnalysis}
                      icon={<Brain aria-hidden="true" className="h-3.5 w-3.5" />}
                    >
                      Generate remediation analysis
                    </EnterpriseButton>
                  ) : null
                }
              >
                {remediationGenerationStatus !== "idle" && (
                  <p className="mb-3 text-sm text-slate-400" role="status">
                    Remediation analysis:{" "}
                    <span className="font-medium text-slate-200">{remediationGenerationStatus}</span>
                  </p>
                )}
                <ResponseBoard
                  incident={incident}
                  sections={sections}
                  remediationPlan={remediationPlan}
                  remediationLoading={remediationLoading}
                  remediationError={remediationError}
                />
              </EnterpriseSection>

              <EnterpriseSection
                title="Governed remediation"
                description="Create, review, approve and convert governed remediation proposals."
              >
                <GovernedRemediationPanel
                  scope="incident"
                  incidentId={incident.id}
                  currentUser={currentUser}
                  canOperate={canOperate}
                  aiRecommendations={governedRecommendations}
                  onChanged={onGovernedRemediationChanged}
                />
              </EnterpriseSection>

              {canOperate && (
                <EnterpriseSection
                  title="Recommended playbooks"
                  description="Read-only guidance from the knowledge base for this incident."
                >
                  <RecommendedPlaybooksPanel
                    response={playbookRecommendations ?? null}
                    loading={Boolean(playbookRecommendationsLoading)}
                    error={playbookRecommendationsError ?? null}
                    generationStatus={playbookGenerationStatus}
                    onGenerate={onGeneratePlaybookRecommendations}
                  />
                </EnterpriseSection>
              )}

              <CompactDisclosure
                title="Governance checks"
                description="AI governance, dry run, rollback readiness and controlled execution eligibility."
                onOpenChange={(open) => open && onRequestRemediationDetails()}
                icon={<ShieldCheck className="h-3.5 w-3.5" />}
              >
                <div className="space-y-3">
                  <p className="text-sm leading-6 text-slate-400">
                    No target-system execution is available from the AI plan endpoint. Only allowlisted product workflow records may be created when policy gates pass.
                  </p>
                  <AIGovernancePanel
                    governance={remediationPlan?.governance}
                    loading={remediationLoading}
                    error={remediationError}
                  />
                  <RemediationDryRunPanel
                    dryRun={remediationDryRun}
                    loading={remediationDryRunLoading}
                    error={remediationDryRunError}
                    waitingForPlan={Boolean(remediationLoading)}
                  />
                  <RollbackReadinessPanel
                    readiness={rollbackReadiness}
                    loading={rollbackReadinessLoading}
                    error={rollbackReadinessError}
                    waitingForPlan={Boolean(remediationLoading)}
                  />
                  <ReplaySimulationPanel
                    replay={remediationReplay}
                    loading={remediationReplayLoading}
                    error={remediationReplayError}
                    waitingForPlan={Boolean(remediationLoading)}
                    canOperate={canOperate}
                    isViewer={isViewer}
                    executionResult={controlledExecutionResult}
                    executionLoadingActionId={controlledExecutionLoadingActionId}
                    executionError={controlledExecutionError}
                    onExecuteApprovedAction={onExecuteApprovedAction}
                  />
                  {controlledResultForAction && (
                    <div className="rounded-md border border-emerald-900/60 bg-emerald-950/20 p-3 text-sm leading-6 text-emerald-200">
                      {controlledResultForAction.summary}
                    </div>
                  )}
                </div>
              </CompactDisclosure>
            </div>
          )}

          {tab === "activity" && (
            <div className="grid gap-5 xl:grid-cols-2">
              <EnterpriseSection title="Analyst notes" description="Investigation rationale and handoff.">
                <AnalystNotesPanel
                  notes={notes}
                  noteDraft={noteDraft}
                  savingNote={savingNote}
                  canOperate={canOperate}
                  isViewer={isViewer}
                  onNoteDraftChange={onNoteDraftChange}
                  onAddNote={onAddNote}
                />
              </EnterpriseSection>

              <div className="min-w-0 space-y-5">
                <EnterpriseSection title="Lifecycle audit" description="Status changes and other recorded events.">
                  <AuditTrail auditEvents={auditEvents} />
                </EnterpriseSection>

                <CompactDisclosure
                  title="Remediation audit"
                  description="Read-only remediation governance chain."
                  onOpenChange={(open) => open && onRequestRemediationDetails()}
                  icon={<FileText className="h-3.5 w-3.5" />}
                >
                  <RemediationAuditTrailPanel
                    auditTrail={remediationAuditTrail}
                    loading={remediationAuditTrailLoading}
                    error={remediationAuditTrailError}
                    waitingForPlan={Boolean(remediationLoading)}
                  />
                </CompactDisclosure>
              </div>
            </div>
          )}

          {tab === "raw" && (
            <div className="space-y-3">
              <p className="text-sm text-slate-400">
                Original records as stored by the platform. Use the Export menu for a full report.
              </p>
              <EvidenceBlock title="Raw Wazuh alert" defaultOpen>
                {rawAlert || "No raw alert available."}
              </EvidenceBlock>
              <EvidenceBlock title="Correlation summary">
                {correlationSummary || "No correlation summary available."}
              </EvidenceBlock>
              <EvidenceBlock title="MITRE metadata">
                {incident.mitre ?? "No MITRE data available."}
              </EvidenceBlock>
            </div>
          )}
        </EnterpriseTabPanel>
      </div>
    </div>
  );
}

function IncidentExportMenu({
  onExport,
}: {
  onExport: (format: "markdown" | "json") => void;
}) {
  const menuRef = useRef<HTMLDetailsElement>(null);

  function choose(format: "markdown" | "json") {
    menuRef.current?.removeAttribute("open");
    onExport(format);
  }

  return (
    <details ref={menuRef} className="relative">
      <summary
        className={cx(
          "inline-flex h-8 cursor-pointer list-none items-center gap-1.5 rounded-lg border px-2.5 text-xs font-medium [&::-webkit-details-marker]:hidden",
          ENTERPRISE_BUTTON_TONE_CLASSES.secondary,
          SOC_CONTROL_CLASSES.focus
        )}
      >
        <FileDown aria-hidden="true" className="h-3.5 w-3.5" />
        Export
        <ChevronDown aria-hidden="true" className="h-3.5 w-3.5" />
      </summary>
      <div className="absolute right-0 z-30 mt-1 w-48 rounded-lg border border-slate-700 bg-slate-900 p-1 shadow-lg shadow-black/20">
        <button
          type="button"
          onClick={() => choose("markdown")}
          className="block w-full rounded-md px-2.5 py-1.5 text-left text-sm text-slate-200 hover:bg-slate-800"
        >
          Markdown report
        </button>
        <button
          type="button"
          onClick={() => choose("json")}
          className="block w-full rounded-md px-2.5 py-1.5 text-left text-sm text-slate-200 hover:bg-slate-800"
        >
          JSON report
        </button>
      </div>
    </details>
  );
}


export default function IncidentDetailPage() {
  const params = useParams();
  const incidentId = String(params.id);

  return <IncidentDetailPageContent key={incidentId} incidentId={incidentId} />;
}

function IncidentDetailPageContent({ incidentId }: { incidentId: string }) {
  const router = useRouter();
  const incidentReportId = reportId(incidentId);

  const [incident, setIncident] = useState<IncidentDetail | null>(null);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [notes, setNotes] = useState<IncidentNote[]>([]);
  const [networkEvidence, setNetworkEvidence] = useState<IncidentNetworkEvidence | null>(null);
  const [dnsEvidence, setDnsEvidence] = useState<IncidentDnsEvidence | null>(null);
  const [aiBrief, setAiBrief] = useState<IncidentAiBriefPreview | null>(null);
  const [aiBriefLoading, setAiBriefLoading] = useState(false);
  const [aiBriefGenerating, setAiBriefGenerating] = useState(false);
  const [aiBriefError, setAiBriefError] = useState<string | null>(null);
  const [playbookRecommendations, setPlaybookRecommendations] =
    useState<RecommendedPlaybooksResponse | null>(null);
  const [playbookRecommendationsLoading, setPlaybookRecommendationsLoading] =
    useState(true);
  const [playbookRecommendationsError, setPlaybookRecommendationsError] =
    useState<string | null>(null);
  const [playbookGenerationStatus, setPlaybookGenerationStatus] =
    useState<AiGenerationStatus>("idle");
  const [remediationPlan, setRemediationPlan] = useState<RemediationPlanPreview | null>(null);
  const [remediationLoading, setRemediationLoading] = useState(false);
  const [remediationError, setRemediationError] = useState<string | null>(null);
  const [remediationGenerationStatus, setRemediationGenerationStatus] =
    useState<AiGenerationStatus>("idle");
  const playbookGenerationActiveRef = useRef(false);
  const remediationGenerationActiveRef = useRef(false);
  const [remediationDryRun, setRemediationDryRun] = useState<RemediationDryRunPreview | null>(null);
  const [remediationDryRunLoading, setRemediationDryRunLoading] = useState(false);
  const [remediationDryRunError, setRemediationDryRunError] = useState<string | null>(null);
  const [rollbackReadiness, setRollbackReadiness] =
    useState<RemediationRollbackReadinessPreview | null>(null);
  const [rollbackReadinessLoading, setRollbackReadinessLoading] = useState(false);
  const [rollbackReadinessError, setRollbackReadinessError] = useState<string | null>(null);
  const [remediationAuditTrail, setRemediationAuditTrail] =
    useState<RemediationAuditTrailPreview | null>(null);
  const [remediationAuditTrailLoading, setRemediationAuditTrailLoading] = useState(false);
  const [remediationAuditTrailError, setRemediationAuditTrailError] = useState<string | null>(null);
  const [remediationReplay, setRemediationReplay] =
    useState<RemediationReplayPreview | null>(null);
  const [remediationReplayLoading, setRemediationReplayLoading] = useState(false);
  const [remediationReplayError, setRemediationReplayError] = useState<string | null>(null);
  const [controlledExecutionResult, setControlledExecutionResult] =
    useState<ControlledSoarExecutionResult | null>(null);
  const [controlledExecutionLoadingActionId, setControlledExecutionLoadingActionId] =
    useState<string | null>(null);
  const [controlledExecutionError, setControlledExecutionError] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState("");
  const [savingNote, setSavingNote] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [creatingCase, setCreatingCase] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [statusDraft, setStatusDraft] = useState("NEW");
  // Dry run, rollback readiness, remediation audit trail and replay are only
  // fetched when the analyst opens them: each request can make the backend
  // generate a remediation plan with the AI model.
  const [remediationDetailsRequested, setRemediationDetailsRequested] = useState(false);

  const canOperate =
    currentUser?.role === "ADMIN" || currentUser?.role === "ANALYST";
  const isViewer = currentUser?.role === "VIEWER";

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setCurrentUser(getStoredUser());

      fetchCurrentUser()
        .then((current) => setCurrentUser(current))
        .catch(() => {
          // authFetch handles expired/invalid sessions globally
        });
    }, 0);

    return () => window.clearTimeout(timer);
  }, []);

  const loadIncident = useCallback(async () => {
    try {
      setRefreshing(true);
      setError(null);
      const [data, auditData, notesData, networkEvidenceData, dnsEvidenceData] = await Promise.all([
        fetchIncident(incidentId),
        fetchIncidentAudit(incidentId),
        fetchIncidentNotes(incidentId),
        fetchIncidentNetworkEvidence(incidentId),
        fetchIncidentDnsEvidence(incidentId),
      ]);

      setIncident(data);
      setStatusDraft(data.status ?? "NEW");
      setAuditEvents(auditData);
      setNotes(notesData);
      setNetworkEvidence(networkEvidenceData);
      setDnsEvidence(dnsEvidenceData);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [incidentId]);

  async function updateStatus(status: string) {
    if (!canOperate) return;
    try {
      setError(null);

      const response = await authFetch(`/incidents/${incidentId}/status`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ status }),
      });

      if (!response.ok) {
        throw new Error(`API error ${response.status}`);
      }

      await loadIncident();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    }
  }

  const refreshAiBrief = useCallback(async (generate = false) => {
    try {
      if (generate) {
        setAiBriefGenerating(true);
      } else {
        setAiBriefLoading(true);
      }
      setAiBriefError(null);

      const data = generate
        ? await generateIncidentAiBrief(incidentId)
        : await fetchIncidentAiBrief(incidentId);

      setAiBrief(data);
    } catch (err) {
      setAiBrief(null);
      setAiBriefError(err instanceof Error ? err.message : "AI brief unavailable");
    } finally {
      setAiBriefLoading(false);
      setAiBriefGenerating(false);
    }
  }, [incidentId]);

  const generateIncidentPlaybookSuggestions = useCallback(async () => {
    if (playbookGenerationActiveRef.current) return;
    playbookGenerationActiveRef.current = true;
    setPlaybookGenerationStatus("queued");
    setPlaybookRecommendationsError(null);
    await new Promise((resolve) => window.setTimeout(resolve, 0));
    setPlaybookGenerationStatus("running");
    try {
      const data = await generateIncidentRecommendedPlaybooks(incidentId);
      setPlaybookRecommendations(data);
      setPlaybookGenerationStatus("completed");
    } catch (err) {
      setPlaybookRecommendationsError(
        err instanceof Error ? err.message : "Playbook generation failed",
      );
      setPlaybookGenerationStatus("failed");
    } finally {
      playbookGenerationActiveRef.current = false;
    }
  }, [incidentId]);

  const generateRemediationAnalysis = useCallback(async () => {
    if (remediationGenerationActiveRef.current) return;
    remediationGenerationActiveRef.current = true;
    setRemediationGenerationStatus("queued");
    setRemediationError(null);
    setRemediationLoading(true);
    await new Promise((resolve) => window.setTimeout(resolve, 0));
    setRemediationGenerationStatus("running");
    try {
      const plan = await generateIncidentRemediationPlan(incidentId);
      setRemediationPlan(plan);
      setRemediationGenerationStatus("completed");
    } catch (err) {
      setRemediationError(
        err instanceof Error ? err.message : "Remediation analysis failed",
      );
      setRemediationGenerationStatus("failed");
    } finally {
      remediationGenerationActiveRef.current = false;
      setRemediationLoading(false);
    }
  }, [incidentId]);

  async function addNote() {
    if (!canOperate) return;

    const note = noteDraft.trim();

    if (!note) return;

    try {
      setSavingNote(true);
      setError(null);

      const response = await authFetch(`/incidents/${incidentId}/notes`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          note,
          created_by: "local_analyst",
        }),
      });

      if (!response.ok) {
        throw new Error(`API error ${response.status}`);
      }

      setNoteDraft("");
      await loadIncident();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setSavingNote(false);
    }
  }

  async function createCaseFromIncident() {
    if (!canOperate) return;

    try {
      setCreatingCase(true);
      setError(null);

      const response = await authFetch(`/incidents/${incidentId}/case`, {
        method: "POST",
      });

      const body = await response.json().catch(() => null);

      if (!response.ok) {
        throw new Error(String(body?.detail ?? `API error ${response.status}`));
      }

      const caseId = body?.case_id ?? body?.item?.id;

      if (!caseId) {
        throw new Error("Case was created but the response did not include a case id.");
      }

      router.push(`/cases/${caseId}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setCreatingCase(false);
    }
  }

  async function executeControlledWorkflowAction(actionId: string) {
    if (!canOperate || controlledExecutionLoadingActionId) return;

    try {
      setControlledExecutionLoadingActionId(actionId);
      setControlledExecutionError(null);
      const result = await executeApprovedRemediationAction(incidentId, actionId);
      setControlledExecutionResult(result);

      const [auditData, notesData, auditTrailData] = await Promise.all([
        fetchIncidentAudit(incidentId),
        fetchIncidentNotes(incidentId),
        fetchIncidentRemediationAuditTrail(incidentId).catch(() => null),
      ]);
      setAuditEvents(auditData);
      setNotes(notesData);
      if (auditTrailData) {
        setRemediationAuditTrail(auditTrailData);
      }
    } catch (err) {
      setControlledExecutionError(
        err instanceof Error ? err.message : "Controlled workflow action failed",
      );
    } finally {
      setControlledExecutionLoadingActionId(null);
    }
  }

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadIncident();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadIncident]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setAiBrief(null);
      setAiBriefError(null);
      void refreshAiBrief(false);
    }, 0);

    return () => window.clearTimeout(timer);
  }, [refreshAiBrief]);

  useEffect(() => {
    if (!canOperate) {
      return;
    }

    let active = true;

    fetchIncidentRecommendedPlaybooks(incidentId)
      .then((data) => {
        if (active) {
          setPlaybookRecommendations(data);
        }
      })
      .catch((err) => {
        if (active) {
          setPlaybookRecommendations(null);
          setPlaybookRecommendationsError(
            err instanceof Error ? err.message : "Playbook recommendations unavailable",
          );
        }
      })
      .finally(() => {
        if (active) {
          setPlaybookRecommendationsLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, [canOperate, incidentId]);

  useEffect(() => {
    let cancelled = false;
    const timer = window.setTimeout(() => {
      setRemediationPlan(null);
      setRemediationError(null);
      setRemediationLoading(true);
      setRemediationDryRun(null);
      setRemediationDryRunError(null);
      setRemediationDryRunLoading(false);
      setRollbackReadiness(null);
      setRollbackReadinessError(null);
      setRollbackReadinessLoading(false);
      setRemediationAuditTrail(null);
      setRemediationAuditTrailError(null);
      setRemediationAuditTrailLoading(false);
      setRemediationReplay(null);
      setRemediationReplayError(null);
      setRemediationReplayLoading(false);
      setControlledExecutionResult(null);
      setControlledExecutionError(null);
      setControlledExecutionLoadingActionId(null);

      async function loadRemediationPlan() {
        try {
          const plan = await fetchIncidentRemediationPlan(incidentId);

          if (!cancelled) {
            setRemediationPlan(plan);
          }
        } catch (err) {
          if (!cancelled) {
            setRemediationPlan(null);
            setRemediationError(
              err instanceof Error ? err.message : "Remediation intelligence unavailable",
            );
          }
        } finally {
          if (!cancelled) {
            setRemediationLoading(false);
          }
        }
      }

      void loadRemediationPlan();
    }, 0);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [incidentId]);

  useEffect(() => {
    const planIncidentId = String(
      remediationPlan?.incident_id ?? remediationPlan?.plan?.incident_id ?? "",
    );

    if (!remediationDetailsRequested || remediationLoading) {
      return;
    }

    let cancelled = false;
    const timer = window.setTimeout(() => {
      if (!remediationPlan || planIncidentId !== incidentId) {
        setRemediationDryRunLoading(false);
        return;
      }

      setRemediationDryRun(null);
      setRemediationDryRunError(null);
      setRemediationDryRunLoading(true);

      async function loadRemediationDryRun() {
        try {
          const dryRun = await fetchIncidentRemediationDryRun(incidentId);

          if (!cancelled) {
            setRemediationDryRun(dryRun);
          }
        } catch (err) {
          if (!cancelled) {
            setRemediationDryRun(null);
            setRemediationDryRunError(
              err instanceof Error ? err.message : "Dry-run simulation unavailable",
            );
          }
        } finally {
          if (!cancelled) {
            setRemediationDryRunLoading(false);
          }
        }
      }

      void loadRemediationDryRun();
    }, 0);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [incidentId, remediationPlan, remediationLoading, remediationDetailsRequested]);

  useEffect(() => {
    const planIncidentId = String(
      remediationPlan?.incident_id ?? remediationPlan?.plan?.incident_id ?? "",
    );

    if (!remediationDetailsRequested || remediationLoading) {
      return;
    }

    let cancelled = false;
    const timer = window.setTimeout(() => {
      if (!remediationPlan || planIncidentId !== incidentId) {
        setRollbackReadinessLoading(false);
        return;
      }

      setRollbackReadiness(null);
      setRollbackReadinessError(null);
      setRollbackReadinessLoading(true);

      async function loadRollbackReadiness() {
        try {
          const readiness = await fetchIncidentRollbackReadiness(incidentId);

          if (!cancelled) {
            setRollbackReadiness(readiness);
          }
        } catch (err) {
          if (!cancelled) {
            setRollbackReadiness(null);
            setRollbackReadinessError(
              err instanceof Error ? err.message : "Rollback readiness unavailable",
            );
          }
        } finally {
          if (!cancelled) {
            setRollbackReadinessLoading(false);
          }
        }
      }

      void loadRollbackReadiness();
    }, 0);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [incidentId, remediationPlan, remediationLoading, remediationDetailsRequested]);

  useEffect(() => {
    const planIncidentId = String(
      remediationPlan?.incident_id ?? remediationPlan?.plan?.incident_id ?? "",
    );

    if (!remediationDetailsRequested || remediationLoading) {
      return;
    }

    let cancelled = false;
    const timer = window.setTimeout(() => {
      if (!remediationPlan || planIncidentId !== incidentId) {
        setRemediationAuditTrailLoading(false);
        return;
      }

      setRemediationAuditTrail(null);
      setRemediationAuditTrailError(null);
      setRemediationAuditTrailLoading(true);

      async function loadRemediationAuditTrail() {
        try {
          const auditTrail = await fetchIncidentRemediationAuditTrail(incidentId);

          if (!cancelled) {
            setRemediationAuditTrail(auditTrail);
          }
        } catch (err) {
          if (!cancelled) {
            setRemediationAuditTrail(null);
            setRemediationAuditTrailError(
              err instanceof Error ? err.message : "Remediation audit trail unavailable",
            );
          }
        } finally {
          if (!cancelled) {
            setRemediationAuditTrailLoading(false);
          }
        }
      }

      void loadRemediationAuditTrail();
    }, 0);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [incidentId, remediationPlan, remediationLoading, remediationDetailsRequested]);

  useEffect(() => {
    const planIncidentId = String(
      remediationPlan?.incident_id ?? remediationPlan?.plan?.incident_id ?? "",
    );

    if (!remediationDetailsRequested || remediationLoading) {
      return;
    }

    let cancelled = false;
    const timer = window.setTimeout(() => {
      if (!remediationPlan || planIncidentId !== incidentId) {
        setRemediationReplayLoading(false);
        return;
      }

      setRemediationReplay(null);
      setRemediationReplayError(null);
      setRemediationReplayLoading(true);

      async function loadRemediationReplay() {
        try {
          const replay = await fetchIncidentRemediationReplay(incidentId);

          if (!cancelled) {
            setRemediationReplay(replay);
          }
        } catch (err) {
          if (!cancelled) {
            setRemediationReplay(null);
            setRemediationReplayError(
              err instanceof Error ? err.message : "Remediation replay unavailable",
            );
          }
        } finally {
          if (!cancelled) {
            setRemediationReplayLoading(false);
          }
        }
      }

      void loadRemediationReplay();
    }, 0);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [incidentId, remediationPlan, remediationLoading, remediationDetailsRequested]);

  const rawAlert = useMemo(() => {
    return prettyJson(incident?.raw_alert ?? null);
  }, [incident]);

  const correlationSummary = useMemo(() => {
    return prettyJson(incident?.correlation_summary ?? null);
  }, [incident]);

  const parsedCorrelationSummary = useMemo(() => {
    return parseCorrelationSummary(incident?.correlation_summary);
  }, [incident]);

  const matchedPatterns = useMemo(() => {
    return Object.entries(parsedCorrelationSummary?.matched_patterns ?? {});
  }, [parsedCorrelationSummary]);

  const matchedAttackChains = parsedCorrelationSummary?.matched_attack_chains ?? [];
  // The correlation engine lists the incident's own alert among the related
  // events; only the other events are related.
  const relatedCorrelationEvents = useMemo(
    () =>
      (parsedCorrelationSummary?.related_event_details ?? []).filter(
        (event) => event.id === undefined || String(event.id) !== incidentId
      ),
    [parsedCorrelationSummary, incidentId]
  );

  const mitreTags = useMemo(() => parseMitreTags(incident?.mitre), [incident]);
  const currentStatus = incident?.status ?? "NEW";

  function exportReport(format: "markdown" | "json") {
    const extension = format === "markdown" ? "md" : "json";
    downloadBackendFile(
      `/reports/incidents/${incidentId}?format=${format}`,
      `incident-${incidentReportId}-enterprise-report.${extension}`
    ).catch((reportError) => alert(reportError.message));
  }

  return (
    <AppShell padding="compact">
      <EnterprisePageHeader
        breadcrumbs={
          <EnterpriseBreadcrumbs
            items={[
              { label: "Incidents", href: "/incidents" },
              { label: `Incident #${incidentId}` },
            ]}
          />
        }
        title={incident?.rule?.trim() || `Incident #${incidentId}`}
        density="compact"
        metadata={
          incident ? (
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <IncidentRiskScore score={incident.risk_score} />
              <EnterpriseStatusBadge value={currentStatus} size="compact" />
              {incident.agent && (
                <Link
                  href={`/incidents?host=${encodeURIComponent(incident.agent)}`}
                  title="Show incidents for this host"
                  className={cx(
                    "inline-flex h-6 items-center gap-1 rounded-md border border-slate-700 px-2 font-mono text-xs text-slate-300 hover:border-slate-500 hover:text-slate-100",
                    SOC_CONTROL_CLASSES.focus
                  )}
                >
                  <Server aria-hidden="true" className="h-3 w-3" />
                  {incident.agent}
                </Link>
              )}
              {mitreTags.slice(0, 3).map((tag) => (
                <span
                  key={tag}
                  className="inline-flex h-6 items-center rounded-md border border-slate-700 px-2 font-mono text-xs text-slate-300"
                >
                  {tag}
                </span>
              ))}
              <span className="text-slate-500">
                #{incident.id} · detected {incident.timestamp_local ?? formatTimestamp(incident.timestamp)}
                {relativeTime(incident.timestamp) ? ` · ${relativeTime(incident.timestamp)}` : ""}
              </span>
            </div>
          ) : null
        }
        secondaryActions={
          <>
            <EnterpriseIconButton
              icon={
                <RefreshCw
                  aria-hidden="true"
                  className={`h-4 w-4 ${refreshing ? "animate-spin" : ""}`}
                />
              }
              label="Refresh incident"
              onClick={loadIncident}
              disabled={refreshing}
            />
            <IncidentExportMenu onExport={exportReport} />
          </>
        }
        primaryAction={
          canOperate && incident ? (
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="incident-status-select" className="sr-only">
                Incident status
              </label>
              <select
                id="incident-status-select"
                value={statusDraft}
                onChange={(event) => setStatusDraft(event.target.value)}
                className={cx(
                  SOC_CONTROL_CLASSES.input,
                  SOC_CONTROL_CLASSES.focus,
                  "h-8 px-2 text-sm"
                )}
              >
                {INCIDENT_STATUSES.map((status) => (
                  <option key={status} value={status}>
                    {formatCorrelationLabel(status)}
                  </option>
                ))}
              </select>
              {statusDraft !== currentStatus && (
                <EnterpriseButton
                  tone="secondary"
                  size="xs"
                  onClick={() => updateStatus(statusDraft)}
                >
                  Apply status
                </EnterpriseButton>
              )}
              <EnterpriseButton
                tone="primary"
                size="xs"
                disabled={creatingCase}
                onClick={createCaseFromIncident}
              >
                {creatingCase ? "Creating case..." : "Create case"}
              </EnterpriseButton>
            </div>
          ) : null
        }
      />

      <div className="space-y-3">
        {loading && (
          <EnterprisePanel>
            <EnterpriseSkeleton label="Loading incident" rows={5} />
          </EnterprisePanel>
        )}

        {error && (
          <EnterpriseErrorState
            title="Incident request failed"
            message={`API error: ${error}`}
            onRetry={loadIncident}
          />
        )}

        {incident && (
          <IncidentWorkspace
            incident={incident}
            auditEvents={auditEvents}
            notes={notes}
            noteDraft={noteDraft}
            savingNote={savingNote}
            canOperate={canOperate}
            isViewer={isViewer}
            currentUser={currentUser}
            aiBrief={aiBrief}
            aiBriefLoading={aiBriefLoading}
            aiBriefError={aiBriefError}
            aiBriefGenerating={aiBriefGenerating}
            playbookRecommendations={playbookRecommendations}
            playbookRecommendationsLoading={playbookRecommendationsLoading}
            playbookRecommendationsError={playbookRecommendationsError}
            playbookGenerationStatus={playbookGenerationStatus}
            remediationPlan={remediationPlan}
            remediationLoading={remediationLoading}
            remediationError={remediationError}
            remediationGenerationStatus={remediationGenerationStatus}
            remediationDryRun={remediationDryRun}
            remediationDryRunLoading={remediationDryRunLoading}
            remediationDryRunError={remediationDryRunError}
            rollbackReadiness={rollbackReadiness}
            rollbackReadinessLoading={rollbackReadinessLoading}
            rollbackReadinessError={rollbackReadinessError}
            remediationAuditTrail={remediationAuditTrail}
            remediationAuditTrailLoading={remediationAuditTrailLoading}
            remediationAuditTrailError={remediationAuditTrailError}
            remediationReplay={remediationReplay}
            remediationReplayLoading={remediationReplayLoading}
            remediationReplayError={remediationReplayError}
            controlledExecutionResult={controlledExecutionResult}
            controlledExecutionLoadingActionId={controlledExecutionLoadingActionId}
            controlledExecutionError={controlledExecutionError}
            networkEvidence={networkEvidence}
            dnsEvidence={dnsEvidence}
            parsedCorrelationSummary={parsedCorrelationSummary}
            matchedPatterns={matchedPatterns}
            matchedAttackChains={matchedAttackChains}
            relatedCorrelationEvents={relatedCorrelationEvents}
            rawAlert={rawAlert}
            correlationSummary={correlationSummary}
            onGenerateAiBrief={() => refreshAiBrief(true)}
            onGeneratePlaybookRecommendations={generateIncidentPlaybookSuggestions}
            onGenerateRemediationAnalysis={generateRemediationAnalysis}
            onNoteDraftChange={setNoteDraft}
            onAddNote={addNote}
            onExecuteApprovedAction={executeControlledWorkflowAction}
            onGovernedRemediationChanged={loadIncident}
            onRequestRemediationDetails={() => setRemediationDetailsRequested(true)}
          />
        )}
      </div>
    </AppShell>
  );
}
