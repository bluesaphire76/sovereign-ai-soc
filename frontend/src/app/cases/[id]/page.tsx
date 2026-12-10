"use client";

import { downloadBackendFile } from "@/lib/download";
import { authFetch } from "@/lib/auth";
import {
  SOC_CONTROL_CLASSES,
  cx,
  severityTone,
  slaTone,
} from "@/lib/semantic-styles";
import {
  findAiSection,
  firstSentence,
  parseAiAnalysisSections,
  type AiAnalysisSection,
} from "@/lib/ai-analysis";

import { Component, useCallback, useEffect, useMemo, useRef, useState, type ErrorInfo, type ReactNode } from "react";
import Link from "next/link";
import AppShell from "@/components/AppShell";
import AiSectionList from "@/components/ai/AiSectionList";
import CaseSeverityRisk from "@/components/cases/CaseSeverityRisk";
import IncidentRiskScore from "@/components/incidents/IncidentRiskScore";
import {
  EnterpriseBadge,
  EnterpriseBreadcrumbs,
  EnterpriseButton,
  EnterpriseDisclosure,
  EnterpriseErrorState,
  EnterpriseFactList,
  EnterpriseIconButton,
  EnterpriseMenu,
  EnterpriseModal,
  EnterprisePageHeader,
  EnterprisePanel,
  EnterpriseSection,
  EnterpriseSeverityBadge,
  EnterpriseSkeleton,
  EnterpriseStatusBadge,
  EnterpriseTabPanel,
  EnterpriseTabs,
  EnterpriseTextButton,
  type EnterpriseFact,
  type EnterpriseMenuItem,
  type EnterpriseTabItem,
} from "@/components/enterprise";
import ContextualAssistantPanel from "../../../components/assistant/ContextualAssistantPanel";
import InvestigationGraph from "../../../components/investigation-graph/InvestigationGraph";
import GovernedRemediationPanel, {
  type GovernedRemediationRecommendation,
} from "../../../components/remediation/GovernedRemediationPanel";
import RecommendedPlaybooksPanel, {
  type AiGenerationStatus,
  type RecommendedPlaybooksResponse,
} from "../../../components/semantic-memory/RecommendedPlaybooksPanel";
import { fetchCurrentUser, getStoredUser, type AuthUser } from "../../../lib/auth";
import { useParams } from "next/navigation";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  FileDown,
  Loader2,
  MessageSquare,
  RefreshCw,
  Server,
  Sparkles,
  UserRound,
} from "lucide-react";

type IncidentCase = {
  id: number;
  group_key: string;
  title: string;
  status: string | null;
  severity: string | null;
  agent: string | null;
  correlation_type: string | null;
  risk_score: number | null;
  summary: string | null;
  created_by: string | null;
  created_at: string | null;
  updated_at: string | null;
  incident_count: number;
  owner: string | null;
  assignee: string | null;
  sla_due_at: string | null;
  sla_status: string | null;
  sla_breach_risk: string | null;
  severity_review: string | null;
  status_reason: string | null;
  last_reviewed_by: string | null;
  last_reviewed_at: string | null;
};

type CaseIncident = {
  id: number;
  status: string | null;
  timestamp: string | null;
  timestamp_local?: string | null;
  timezone?: string | null;
  agent: string | null;
  rule: string | null;
  level: number | null;
  risk_score: number | null;
  correlation_score: number | null;
  correlated: boolean | null;
  correlation_type: string | null;
  recommended_priority: string | null;
};

type CaseAIAnalysis = {
  id: number;
  case_id: number;
  model: string | null;
  analysis: string;
  recommended_status: string | null;
  recommended_severity: string | null;
  created_by: string | null;
  created_at: string | null;
};

type CaseAIAnalysisResponse = {
  item: CaseAIAnalysis | null;
};

type CaseAudit = {
  id: number;
  case_id: number;
  event_type: string;
  old_value: string | null;
  new_value: string | null;
  comment: string | null;
  created_by: string | null;
  created_at: string | null;
};

type CaseTimelineItem = {
  timestamp: string | null;
  event_type: string;
  title: string;
  description: string | null;
  actor: string | null;
  severity: string | null;
  status: string | null;
  source: string | null;
  reference_id: number | string | null;
  details: Record<string, unknown>;
};

type CaseTimelineResponse = {
  case_id: number;
  generated_at: string | null;
  count: number;
  items: CaseTimelineItem[];
};

type CaseClosureChecklist = {
  id: number;
  case_id: number;
  root_cause: string | null;
  evidence_reviewed: string | null;
  actions_summary: string | null;
  closure_reason: string | null;
  closure_decision: string | null;
  final_severity: string | null;
  residual_risk: string | null;
  closure_approved: boolean | null;
  closure_approved_by: string | null;
  closure_approved_at: string | null;
  reviewed_by: string | null;
  reviewed_at: string | null;
  created_at: string | null;
  updated_at: string | null;
};

type CaseClosureResponse = {
  case_id: number;
  case_status: string | null;
  ready_to_close: boolean;
  missing_items: string[];
  open_action_count: number;
  checklist: CaseClosureChecklist | null;
};

type CaseClosureSemanticItem = {
  source_type: string;
  source: string;
  score: number | null;
  excerpt: string;
  case_id?: number | null;
  case_title?: string | null;
  case_status?: string | null;
  case_severity?: string | null;
  closure_decision?: string | null;
  final_severity?: string | null;
  closure_approved?: boolean | null;
  incident_count?: number | null;
  rule_id?: string | null;
  rule_type?: string | null;
  name?: string | null;
  status?: string | null;
  enabled?: boolean | null;
  scope?: string | null;
  matcher_kind?: string | null;
  owner?: string | null;
  incident_id?: number | null;
  risk_score?: number | null;
  rule?: string | null;
  agent?: string | null;
  mitre?: string | null;
  correlation_type?: string | null;
  recommended_priority?: string | null;
};

type CaseClosureSemanticContextResponse = {
  case_id: number;
  enabled: boolean;
  status: string;
  ready_to_close: boolean;
  missing_items: string[];
  open_action_count: number;
  similar_closures: CaseClosureSemanticItem[];
  related_detection_controls: CaseClosureSemanticItem[];
  similar_historical_incidents: CaseClosureSemanticItem[];
  related_playbooks: CaseClosureSemanticItem[];
  warnings: string[];
  result_count: number;
  decision_boundary: string;
  message: string;
  error_type?: string | null;
};

type ClosureForm = {
  root_cause: string;
  evidence_reviewed: string;
  actions_summary: string;
  closure_reason: string;
  closure_decision: string;
  final_severity: string;
  residual_risk: string;
  closure_approved: boolean;
  closure_approved_by: string;
};

type CaseAction = {
  id: number;
  case_id: number;
  title: string;
  description: string | null;
  category: string;
  priority: string;
  status: string;
  due_at: string | null;
  completed_at: string | null;
  created_by: string | null;
  created_at: string | null;
  updated_at: string | null;
};

type CaseActionSuggestion = {
  title: string;
  description?: string | null;
  category?: string | null;
  priority?: string | null;
  due_hours?: number | null;
  suggested_due_at?: string | null;
};

type CaseGenerationJobType = "analysis" | "action-suggestions";

type CaseGenerationJobStatus = "PENDING" | "RUNNING" | "SUCCESS" | "ERROR";

type CaseGenerationJob = {
  job_id: string;
  case_id: number;
  job_type: CaseGenerationJobType;
  status: CaseGenerationJobStatus;
  requested_by_username?: string | null;
  result_reference_id?: number | null;
  result?: unknown;
  error?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
};

type CaseGenerationJobResponse = {
  item: CaseGenerationJob | null;
};


type WorkflowForm = {
  owner: string;
  assignee: string;
  status: string;
  severity: string;
  sla_due_at: string;
  status_reason: string;
};

type ActionForm = {
  title: string;
  description: string;
  category: string;
  priority: string;
  due_at: string;
};

function timelineEventClass(value: string | null | undefined) {
  const eventType = value ?? "";

  if (eventType.includes("INCIDENT")) {
    return "border-orange-500 bg-orange-500";
  }

  if (eventType.includes("AI")) {
    return "border-violet-500 bg-violet-500";
  }

  if (eventType.includes("ACTION")) {
    return "border-cyan-500 bg-cyan-500";
  }

  if (eventType.includes("CLOSURE") || eventType.includes("CLOSED")) {
    return "border-emerald-500 bg-emerald-500";
  }

  if (eventType.includes("AUDIT") || eventType.includes("WORKFLOW")) {
    return "border-slate-500 bg-slate-500";
  }

  return "border-slate-400 bg-slate-400";
}

function toDatetimeLocalValue(value: string | null | undefined) {
  if (!value) return "";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return "";
  }

  const offsetMs = date.getTimezoneOffset() * 60_000;
  return new Date(date.getTime() - offsetMs).toISOString().slice(0, 16);
}

function workflowFormFromCase(item: IncidentCase): WorkflowForm {
  return {
    owner: item.owner ?? "",
    assignee: item.assignee ?? "",
    status: item.status ?? "OPEN",
    severity: item.severity_review ?? item.severity ?? "LOW",
    sla_due_at: toDatetimeLocalValue(item.sla_due_at),
    status_reason: item.status_reason ?? "",
  };
}

function closureFormFromResponse(
  response: CaseClosureResponse | null
): ClosureForm {
  const checklist = response?.checklist;

  return {
    root_cause: checklist?.root_cause ?? "",
    evidence_reviewed: checklist?.evidence_reviewed ?? "",
    actions_summary: checklist?.actions_summary ?? "",
    closure_reason: checklist?.closure_reason ?? "",
    closure_decision: checklist?.closure_decision ?? "RESOLVED",
    final_severity: checklist?.final_severity ?? "LOW",
    residual_risk: checklist?.residual_risk ?? "",
    closure_approved: Boolean(checklist?.closure_approved),
    closure_approved_by: checklist?.closure_approved_by ?? "",
  };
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

function formatSemanticScore(value: number | null | undefined) {
  if (value === null || value === undefined) return "-";
  return Number(value).toFixed(3);
}

async function extractApiErrorMessage(
  response: Response,
  fallback: string
): Promise<string> {
  const payload = await response.json().catch(() => null);
  const detail = payload?.detail;

  if (typeof detail === "string") {
    return detail;
  }

  if (detail && typeof detail === "object") {
    const message =
      typeof detail.message === "string"
        ? detail.message
        : fallback;

    const missingItems = Array.isArray(detail.missing_items)
      ? detail.missing_items
      : [];

    const lines = [message];

    if (missingItems.length > 0) {
      lines.push("");
      lines.push("What still needs to be fixed:");

      for (const item of missingItems) {
        lines.push(`- ${item}`);
      }
    }

    if (
      typeof detail.open_action_count === "number" &&
      detail.open_action_count > 0
    ) {
      lines.push("");
      lines.push(
        "Resolve open or in-progress actions by marking them as DONE or CANCELLED before closing the case."
      );
    }

    return lines.join("\n");
  }

  return fallback;
}

async function fetchCase(id: string): Promise<IncidentCase> {
  const response = await authFetch(`/cases/${id}`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}

async function fetchCaseIncidents(id: string): Promise<CaseIncident[]> {
  const response = await authFetch(`/cases/${id}/incidents`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}

async function fetchCaseAnalysis(id: string): Promise<CaseAIAnalysis | null> {
  const response = await authFetch(`/cases/${id}/analysis`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  const data = (await response.json()) as CaseAIAnalysisResponse;
  return data.item;
}

async function fetchCaseAudit(id: string): Promise<CaseAudit[]> {
  const response = await authFetch(`/cases/${id}/audit`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}

async function updateCaseWorkflow(
  id: string,
  payload: {
    owner: string;
    assignee?: string;
    status: string;
    severity: string;
    sla_due_at: string;
    status_reason: string;
    reviewed_by: string;
  }
): Promise<IncidentCase> {
  const response = await authFetch(`/cases/${id}/workflow`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, `API error ${response.status}`)
    );
  }

  return response.json();
}

async function fetchCaseTimeline(id: string): Promise<CaseTimelineResponse> {
  const response = await authFetch(`/cases/${id}/timeline`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, `API error ${response.status}`)
    );
  }

  return response.json();
}

async function fetchCaseClosure(id: string): Promise<CaseClosureResponse> {
  const response = await authFetch(`/cases/${id}/closure`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, `API error ${response.status}`)
    );
  }

  return response.json();
}

async function fetchCaseClosureSemanticContext(
  id: string
): Promise<CaseClosureSemanticContextResponse> {
  const response = await authFetch(`/cases/${id}/closure/semantic-context`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, `API error ${response.status}`)
    );
  }

  return response.json();
}

async function fetchCaseRecommendedPlaybooks(
  id: string
): Promise<RecommendedPlaybooksResponse> {
  const response = await authFetch(`/cases/${id}/recommended-playbooks`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, `API error ${response.status}`)
    );
  }

  return response.json();
}

async function generateCaseRecommendedPlaybooks(
  id: string
): Promise<RecommendedPlaybooksResponse> {
  const response = await authFetch(`/cases/${id}/recommended-playbooks`, {
    method: "POST",
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(
        response,
        `Playbook generation failed ${response.status}`
      )
    );
  }
  return response.json();
}

async function updateCaseClosure(
  id: string,
  payload: ClosureForm & {
    reviewed_by: string;
  }
): Promise<CaseClosureResponse> {
  const response = await authFetch(`/cases/${id}/closure`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw new Error(
      await extractApiErrorMessage(response, `API error ${response.status}`)
    );
  }

  return response.json();
}

async function fetchCaseActions(id: string): Promise<CaseAction[]> {
  const response = await authFetch(`/cases/${id}/actions`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}


function sleep(ms: number) {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function isRunningCaseGenerationJob(job: CaseGenerationJob | null): job is CaseGenerationJob {
  return job?.status === "PENDING" || job?.status === "RUNNING";
}

function caseGenerationJobError(job: CaseGenerationJob) {
  return job.error || `Generation job ${job.status.toLowerCase()}`;
}

function caseGenerationJobResultAsRecord(job: CaseGenerationJob) {
  if (!job.result || typeof job.result !== "object") {
    throw new Error("Generation job completed without a readable result.");
  }

  return job.result as Record<string, unknown>;
}

function caseAnalysisFromJob(job: CaseGenerationJob): CaseAIAnalysis {
  return caseGenerationJobResultAsRecord(job) as unknown as CaseAIAnalysis;
}

function actionSuggestionsFromJob(job: CaseGenerationJob): CaseActionSuggestion[] {
  const result = job.result;

  if (Array.isArray(result)) {
    return result as CaseActionSuggestion[];
  }

  const payload = caseGenerationJobResultAsRecord(job);

  if (Array.isArray(payload.actions)) {
    return payload.actions as CaseActionSuggestion[];
  }

  throw new Error("Generation job completed without action suggestions.");
}

async function startCaseGenerationJob(
  id: string,
  jobType: CaseGenerationJobType
): Promise<CaseGenerationJob> {
  const response = await authFetch(`/cases/${id}/ai-generation/${jobType}`, {
    method: "POST",
  });

  if (!response.ok) {
    const payload = await response.json().catch(() => null);
    throw new Error(payload?.detail || `API error ${response.status}`);
  }

  return response.json();
}

async function fetchLatestCaseGenerationJob(
  id: string,
  jobType: CaseGenerationJobType
): Promise<CaseGenerationJob | null> {
  const response = await authFetch(`/cases/${id}/ai-generation/${jobType}/latest`, {
    cache: "no-store",
  });

  if (!response.ok) {
    const payload = await response.json().catch(() => null);
    throw new Error(payload?.detail || `API error ${response.status}`);
  }

  const payload = (await response.json()) as CaseGenerationJobResponse;
  return payload.item;
}

async function fetchCaseGenerationJob(
  id: string,
  jobId: string
): Promise<CaseGenerationJob> {
  const response = await authFetch(`/cases/${id}/ai-generation/jobs/${jobId}`, {
    cache: "no-store",
  });

  if (!response.ok) {
    const payload = await response.json().catch(() => null);
    throw new Error(payload?.detail || `API error ${response.status}`);
  }

  return response.json();
}

async function waitForCaseGenerationJob(
  id: string,
  initialJob: CaseGenerationJob
): Promise<CaseGenerationJob> {
  let job = initialJob;

  for (let attempt = 0; attempt < 900; attempt += 1) {
    if (job.status === "SUCCESS") {
      return job;
    }

    if (job.status === "ERROR") {
      throw new Error(caseGenerationJobError(job));
    }

    await sleep(2000);
    job = await fetchCaseGenerationJob(id, job.job_id);
  }

  throw new Error("Generation job is still running after the client wait limit.");
}

async function generateCaseActionSuggestions(
  id: string
): Promise<CaseActionSuggestion[]> {
  const job = await waitForCaseGenerationJob(
    id,
    await startCaseGenerationJob(id, "action-suggestions")
  );

  return actionSuggestionsFromJob(job);
}

async function createCaseAction(
  id: string,
  payload: {
    title: string;
    description: string;
    category: string;
    priority: string;
    due_at: string;
    created_by: string;
  }
): Promise<CaseAction> {
  const response = await authFetch(`/cases/${id}/actions`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}

async function updateCaseAction(
  caseId: string,
  actionId: number,
  payload: {
    status?: string;
    priority?: string;
    updated_by: string;
  }
): Promise<CaseAction> {
  const response = await authFetch(`/cases/${caseId}/actions/${actionId}`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}

async function generateCaseAnalysis(id: string): Promise<CaseAIAnalysis> {
  const job = await waitForCaseGenerationJob(
    id,
    await startCaseGenerationJob(id, "analysis")
  );

  return caseAnalysisFromJob(job);
}

type CaseJsonValue =
  | string
  | number
  | boolean
  | null
  | CaseJsonValue[]
  | { [key: string]: CaseJsonValue };

function cleanCaseAiRawAnalysis(value: string): string {
  return value
    .trim()
    .replace(/^```json\s*/i, "")
    .replace(/^```\s*/i, "")
    .replace(/```$/i, "")
    .trim();
}

function parseCaseAiJson(value: string): CaseJsonValue | null {
  const cleaned = cleanCaseAiRawAnalysis(value);

  try {
    return JSON.parse(cleaned) as CaseJsonValue;
  } catch {
    return null;
  }
}

function isCaseJsonObject(value: CaseJsonValue): value is { [key: string]: CaseJsonValue } {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCaseEmptyJsonValue(value: CaseJsonValue): boolean {
  if (value === null || value === undefined) return true;
  if (typeof value === "string") return value.trim().length === 0;
  if (Array.isArray(value)) return value.length === 0 || value.every(isCaseEmptyJsonValue);
  if (isCaseJsonObject(value)) return Object.values(value).every(isCaseEmptyJsonValue);
  return false;
}

function humanizeCaseAiKey(key: string): string {
  return key
    .replace(/^["']|["']$/g, "")
    .replace(/_/g, " ")
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

type CaseAiDecisionSectionId =
  | "executive_summary"
  | "risk_assessment"
  | "key_evidence"
  | "soc_hypothesis"
  | "recommended_immediate_actions"
  | "suggested_remediation"
  | "operational_recommendation";

type CaseAiDecisionSectionDefinition = {
  id: CaseAiDecisionSectionId;
  title: string;
  description: string;
  keywords: string[];
  tone: string;
};

type CaseAiDecisionSection = CaseAiDecisionSectionDefinition & {
  items: string[];
};

const CASE_AI_DECISION_SECTIONS: CaseAiDecisionSectionDefinition[] = [
  {
    id: "executive_summary",
    title: "Executive summary",
    description: "Short analyst-ready summary of the case.",
    keywords: ["executive summary", "summary"],
    tone: "border-violet-800 bg-violet-950/20",
  },
  {
    id: "risk_assessment",
    title: "Risk assessment",
    description: "Severity, impact and confidence drivers.",
    keywords: ["risk assessment", "risk", "severity", "impact"],
    tone: "border-orange-800 bg-orange-950/20",
  },
  {
    id: "key_evidence",
    title: "Key evidence",
    description: "Signals, incidents and correlations supporting the assessment.",
    keywords: ["key evidence", "evidence", "incidents", "mitre", "attack"],
    tone: "border-cyan-800 bg-cyan-950/20",
  },
  {
    id: "soc_hypothesis",
    title: "SOC hypothesis",
    description: "Possible interpretation, false positive angle and missing evidence.",
    keywords: ["soc hypothesis", "hypothesis", "false positive", "missing evidence", "legitimate"],
    tone: "border-slate-700 bg-slate-950",
  },
  {
    id: "recommended_immediate_actions",
    title: "Recommended immediate actions",
    description: "Checks the analyst should perform next.",
    keywords: ["recommended immediate actions", "immediate actions", "recommended actions", "actions"],
    tone: "border-emerald-800 bg-emerald-950/20",
  },
  {
    id: "suggested_remediation",
    title: "Suggested remediation",
    description: "Defensive improvements requiring human validation.",
    keywords: ["suggested remediation", "remediation", "hardening", "containment"],
    tone: "border-emerald-800 bg-emerald-950/20",
  },
  {
    id: "operational_recommendation",
    title: "Operational recommendation",
    description: "Recommended status, severity and single next step.",
    keywords: ["operational recommendation", "recommended status", "recommended severity", "next step"],
    tone: "border-blue-800 bg-blue-950/20",
  },
];

function normalizeCaseAiText(value: string) {
  return value
    .toLowerCase()
    .replace(/[_-]+/g, " ")
    .replace(/[^a-z0-9\s]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function cleanCaseAiLine(value: string) {
  return value
    .replace(/^[-*•]\s+/, "")
    .replace(/^\d+[.)]\s+/, "")
    .replace(/^#{1,6}\s*/, "")
    .replace(/^["']|["']$/g, "")
    .replace(/^\*\*(.*)\*\*$/, "$1")
    .trim();
}

function matchCaseAiSection(value: string): CaseAiDecisionSectionDefinition | null {
  const normalized = normalizeCaseAiText(cleanCaseAiLine(value));

  if (!normalized) return null;

  return (
    CASE_AI_DECISION_SECTIONS.find((section) =>
      section.keywords.some((keyword) => {
        const normalizedKeyword = normalizeCaseAiText(keyword);
        return (
          normalized === normalizedKeyword ||
          normalized.startsWith(`${normalizedKeyword} `) ||
          normalized.startsWith(`${normalizedKeyword}:`) ||
          normalized.includes(normalizedKeyword)
        );
      })
    ) ?? null
  );
}

function emptyCaseAiDecisionSections(): CaseAiDecisionSection[] {
  return CASE_AI_DECISION_SECTIONS.map((section) => ({
    ...section,
    items: [],
  }));
}

function pushCaseAiDecisionItem(
  sections: CaseAiDecisionSection[],
  sectionId: CaseAiDecisionSectionId,
  value: string
) {
  const cleaned = cleanCaseAiLine(value);

  if (!cleaned || ["{", "}", "[", "]", ",", ":"].includes(cleaned)) {
    return;
  }

  const section = sections.find((item) => item.id === sectionId);

  if (section && !section.items.includes(cleaned)) {
    section.items.push(cleaned);
  }
}

function caseJsonValueToDecisionLines(value: CaseJsonValue): string[] {
  if (isCaseEmptyJsonValue(value)) return [];

  if (typeof value !== "object" || value === null) {
    return [String(value)];
  }

  if (Array.isArray(value)) {
    return value.flatMap(caseJsonValueToDecisionLines);
  }

  return Object.entries(value).flatMap(([key, entryValue]) => {
    const lines = caseJsonValueToDecisionLines(entryValue);
    const title = humanizeCaseAiKey(key);

    if (lines.length === 0) return [];

    if (lines.length === 1) {
      return [`${title}: ${lines[0]}`];
    }

    return [`${title}:`, ...lines];
  });
}

function buildCaseAiDecisionSectionsFromJson(value: CaseJsonValue): CaseAiDecisionSection[] {
  const sections = emptyCaseAiDecisionSections();

  if (!isCaseJsonObject(value)) {
    for (const line of caseJsonValueToDecisionLines(value)) {
      pushCaseAiDecisionItem(sections, "executive_summary", line);
    }

    return sections;
  }

  for (const [key, entryValue] of Object.entries(value)) {
    const matchedSection = matchCaseAiSection(key);
    const targetSectionId = matchedSection?.id ?? "key_evidence";

    for (const line of caseJsonValueToDecisionLines(entryValue)) {
      pushCaseAiDecisionItem(sections, targetSectionId, line);
    }
  }

  return sections;
}

type CaseAiAnalysisBoundaryProps = {
  children: ReactNode;
  fallback: ReactNode;
  resetKey: string | number | null;
};

type CaseAiAnalysisBoundaryState = {
  hasError: boolean;
};

class CaseAiAnalysisBoundary extends Component<
  CaseAiAnalysisBoundaryProps,
  CaseAiAnalysisBoundaryState
> {
  state: CaseAiAnalysisBoundaryState = { hasError: false };

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  componentDidUpdate(previousProps: CaseAiAnalysisBoundaryProps) {
    if (previousProps.resetKey !== this.props.resetKey && this.state.hasError) {
      this.setState({ hasError: false });
    }
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error("Case AI analysis render failed", error, errorInfo);
  }

  render() {
    if (this.state.hasError) {
      return this.props.fallback;
    }

    return this.props.children;
  }
}

function CaseAiAnalysisFallback({ analysis }: { analysis: string }) {
  return (
    <div className="space-y-3">
      <p className="text-sm leading-6 text-amber-200">
        The structured view could not be shown. This is the original AI output.
      </p>
      <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-5 text-slate-300">
        {analysis || "No AI analysis available."}
      </pre>
    </div>
  );
}

function displayCaseGeneratedBy(value?: string | null): string {
  const normalized = (value ?? "").trim();

  if (!normalized || normalized.toLowerCase() === "llm") {
    return "SOC AI Agent";
  }

  return normalized;
}

function reportId(value: string | number) {
  return String(value).padStart(6, "0");
}

function semanticItemTitle(item: CaseClosureSemanticItem) {
  if (item.case_id) {
    return `Case #${item.case_id}${item.case_title ? ` · ${item.case_title}` : ""}`;
  }

  if (item.rule_id || item.name) {
    return [item.rule_id, item.name].filter(Boolean).join(" · ");
  }

  if (item.incident_id) {
    return `Incident #${item.incident_id}${item.rule ? ` · ${item.rule}` : ""}`;
  }

  return item.source || "Semantic memory result";
}

function semanticItemMeta(item: CaseClosureSemanticItem) {
  const values = [
    item.closure_decision,
    item.final_severity,
    item.case_status,
    item.rule_type,
    item.status,
    item.enabled === undefined || item.enabled === null
      ? null
      : item.enabled
        ? "Enabled"
        : "Disabled",
    item.risk_score === undefined || item.risk_score === null
      ? null
      : `Risk ${item.risk_score}`,
    item.recommended_priority,
  ];

  return values.filter(Boolean).slice(0, 4) as string[];
}

function SemanticContextList({
  title,
  items,
  emptyLabel,
}: {
  title: string;
  items: CaseClosureSemanticItem[];
  emptyLabel: string;
}) {
  return (
    <div className="min-w-0">
      <h3 className="flex items-baseline gap-2 text-sm font-semibold text-slate-100">
        {title}
        <span className="text-xs font-normal text-slate-500">{items.length}</span>
      </h3>

      {items.length === 0 ? (
        <p className="mt-1.5 text-sm text-slate-500">{emptyLabel}</p>
      ) : (
        <ul className="mt-2 space-y-2">
          {items.slice(0, 3).map((item, index) => (
            <li
              key={`${title}-${item.source}-${index}`}
              className={cx(SOC_CONTROL_CLASSES.panel, "min-w-0 p-3")}
            >
              <div className="truncate text-sm font-medium text-slate-100">
                {semanticItemTitle(item)}
              </div>
              <div className="mt-1 text-xs text-slate-500">
                {[
                  item.source_type.replaceAll("_", " "),
                  `score ${formatSemanticScore(item.score)}`,
                  ...semanticItemMeta(item),
                ].join(" · ")}
              </div>
              <p className="mt-1.5 line-clamp-3 text-sm leading-6 text-slate-400">
                {item.excerpt}
              </p>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function CaseClosureSemanticContextPanel({
  context,
  loading,
  error,
  onRefresh,
}: {
  context: CaseClosureSemanticContextResponse | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}) {
  const status = context?.status ?? (loading ? "LOADING" : "UNAVAILABLE");

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
        <div className="min-w-0">
          <EnterpriseStatusBadge value={status} size="compact">
            {formatLabel(status)}
          </EnterpriseStatusBadge>
          <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-400">
            {context?.message ??
              (loading
                ? "Retrieving advisory semantic memory for the closure review."
                : "No semantic context is available.")}
          </p>
        </div>
        <EnterpriseButton
          tone="secondary"
          size="xs"
          disabled={loading}
          onClick={onRefresh}
          icon={
            loading ? (
              <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Bot aria-hidden="true" className="h-3.5 w-3.5" />
            )
          }
        >
          Refresh context
        </EnterpriseButton>
      </div>

      {error && (
        <p className="text-sm text-amber-300" role="status">
          {error}
        </p>
      )}

      {context && (
        <>
          {context.warnings.length > 0 && (
            <div className="rounded-lg border border-amber-800/70 bg-amber-950/25 p-3">
              <h3 className="flex items-center gap-2 text-sm font-medium text-amber-100">
                <AlertTriangle aria-hidden="true" className="h-4 w-4" />
                Review signals
              </h3>
              <ul className="mt-1.5 list-disc space-y-1 pl-5 text-sm leading-6 text-amber-100/90">
                {context.warnings.map((warning) => (
                  <li key={warning}>{warning}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="grid gap-5 lg:grid-cols-2">
            <SemanticContextList
              title="Similar closures"
              items={context.similar_closures}
              emptyLabel="No final, approved closure precedent found."
            />
            <SemanticContextList
              title="Related detection controls"
              items={context.related_detection_controls}
              emptyLabel="No related detection-control memory found."
            />
            <SemanticContextList
              title="Similar historical incidents"
              items={context.similar_historical_incidents}
              emptyLabel="No similar historical incident found."
            />
            <SemanticContextList
              title="Related playbooks"
              items={context.related_playbooks}
              emptyLabel="No related playbook found."
            />
          </div>

          <p className="text-sm leading-6 text-slate-400">{context.decision_boundary}</p>
        </>
      )}
    </div>
  );
}

type CaseTabId =
  | "overview"
  | "ai"
  | "incidents"
  | "graph"
  | "actions"
  | "response"
  | "closure"
  | "activity";

const CASE_TAB_IDS: readonly CaseTabId[] = [
  "overview",
  "ai",
  "incidents",
  "graph",
  "actions",
  "response",
  "closure",
  "activity",
];

const CASE_TABS_ID_PREFIX = "case";
const CASE_ASSISTANT_ANCHOR = "case-assistant";

const CASE_STATUS_VALUES = [
  "OPEN",
  "TRIAGED",
  "INVESTIGATING",
  "ESCALATED",
  "CLOSED",
  "FALSE_POSITIVE",
] as const;
const SEVERITY_VALUES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;
const ACTION_STATUS_VALUES = ["OPEN", "IN_PROGRESS", "DONE", "CANCELLED"] as const;
const ACTION_CATEGORIES = [
  "INVESTIGATION",
  "CONTAINMENT",
  "EVIDENCE_REVIEW",
  "ESCALATION",
  "CLOSURE",
  "OTHER",
] as const;
const CLOSURE_DECISIONS = [
  "RESOLVED",
  "FALSE_POSITIVE",
  "ACCEPTED_RISK",
  "DUPLICATE",
  "OTHER",
] as const;

type CaseQuickAction = "ASSIGN_TO_ME" | "START_INVESTIGATION" | "ESCALATE_CASE" | "CLOSE_CASE";

const CASE_FIELD_CLASS = cx(
  SOC_CONTROL_CLASSES.input,
  SOC_CONTROL_CLASSES.focus,
  "w-full px-3 py-2 text-sm placeholder:text-slate-600"
);
const CASE_COMPACT_SELECT_CLASS = cx(
  SOC_CONTROL_CLASSES.input,
  SOC_CONTROL_CLASSES.focus,
  "h-8 px-2 text-sm"
);

function isCaseTab(value: string): value is CaseTabId {
  return (CASE_TAB_IDS as readonly string[]).includes(value);
}

const LABEL_ACRONYMS = new Set(["ai", "dns", "id", "ip", "mitre", "sca", "sla", "soc"]);

/** "AI_ANALYSIS_GENERATED" -> "AI analysis generated". */
function formatLabel(value: string | null | undefined) {
  if (!value) return "-";
  return value
    .replaceAll("_", " ")
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .map((word, index) =>
      LABEL_ACRONYMS.has(word)
        ? word.toUpperCase()
        : index === 0
          ? word.charAt(0).toUpperCase() + word.slice(1)
          : word
    )
    .join(" ");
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

function shortTime(value: string | null | undefined, withDate: boolean) {
  if (!value) return "-";

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;

  return date.toLocaleString("it-CH", {
    timeZone: "Europe/Zurich",
    ...(withDate ? { day: "2-digit", month: "2-digit" } : {}),
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function spansSeveralDays(values: Array<string | null | undefined>) {
  const days = new Set(
    values
      .filter((value): value is string => Boolean(value))
      .map((value) =>
        new Date(value).toLocaleDateString("it-CH", { timeZone: "Europe/Zurich" })
      )
  );
  return days.size > 1;
}

function byTimestamp<T>(items: T[], pick: (item: T) => string | null | undefined) {
  return [...items].sort(
    (a, b) => (Date.parse(pick(a) ?? "") || 0) - (Date.parse(pick(b) ?? "") || 0)
  );
}

/**
 * The case analysis is usually numbered text ("1. Executive summary", ...);
 * older analyses can be JSON. Both become titled sections.
 */
function caseAiSections(analysis: string): AiAnalysisSection[] {
  const parsedJson = parseCaseAiJson(analysis);

  if (parsedJson !== null && typeof parsedJson === "object") {
    return buildCaseAiDecisionSectionsFromJson(parsedJson)
      .filter((section) => section.items.length > 0)
      .map((section) => ({ title: section.title, paragraphs: [], bullets: section.items }));
  }

  return parseAiAnalysisSections(analysis);
}

const RECOMMENDATION_VALUES = {
  status: "OPEN|TRIAGED|INVESTIGATING|ESCALATED|CLOSED|FALSE[_ ]POSITIVE",
  severity: "CRITICAL|HIGH|MEDIUM|LOW",
} as const;

/**
 * Reads an explicit "Recommended status: X" or "Recommended severity: X"
 * from the analysis. The stored recommended_* fields are not used: the backend
 * fills them with the first matching word anywhere in the text.
 */
function statedRecommendation(analysis: string, kind: "status" | "severity"): string | null {
  const pattern = new RegExp(
    `recommended[\\s_]+${kind}["']?\\s*\\**\\s*(?:[:=-]|is)?\\s*\\**\\s*["']?(${RECOMMENDATION_VALUES[kind]})\\b`,
    "i"
  );
  const match = analysis.match(pattern);
  return match ? match[1].toUpperCase().replace(" ", "_") : null;
}

function sectionItems(section: AiAnalysisSection | undefined): string[] {
  return section ? [...section.paragraphs, ...section.bullets] : [];
}

function caseAiSummary(sections: AiAnalysisSection[]): string[] {
  const summary = findAiSection(sections, "executive summary", "summary") ?? sections[0];
  return sectionItems(summary).slice(0, 5);
}

function caseAssessedSeverity(sections: AiAnalysisSection[], analysis: string): string {
  const risk = findAiSection(sections, "risk assessment", "risk");
  const actual = sectionItems(risk).find((item) => /^actual severity\b/i.test(item));
  if (actual) return firstSentence(actual.replace(/^actual severity\s*[:\-–]?\s*/i, ""));

  const stated = statedRecommendation(analysis, "severity");
  return stated ? formatLabel(stated) : "";
}

function caseSuggestedNextStep(sections: AiAnalysisSection[]): string {
  const operational = findAiSection(sections, "operational recommendation");
  const next = sectionItems(operational).find((item) => /next step/i.test(item));
  if (next) return next.replace(/^[^:]*next step[^:]*:\s*/i, "").trim();

  const actions = findAiSection(sections, "immediate actions", "recommended actions", "recommended checks");
  return sectionItems(actions)[0] ?? "";
}

/** The answer stops mid-sentence before the final operational recommendation. */
function caseAnalysisLooksCut(analysis: string, sections: AiAnalysisSection[]): boolean {
  const text = analysis.trim();
  if (!text || parseCaseAiJson(text) !== null) return false;
  if (findAiSection(sections, "operational recommendation")) return false;
  return !/[.!?)\]"'`]$/.test(text);
}

function CaseField({
  label,
  children,
  className,
}: {
  label: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <label className={cx("block min-w-0", className)}>
      <span className="mb-1.5 block text-sm text-slate-400">{label}</span>
      {children}
    </label>
  );
}

function CaseAiAssessment({
  caseAnalysis,
  generatingAnalysis,
  canOperate,
  onGenerate,
  onOpenAnalysis,
  onAskAssistant,
}: {
  caseAnalysis: CaseAIAnalysis | null;
  generatingAnalysis: boolean;
  canOperate: boolean;
  onGenerate: () => void;
  onOpenAnalysis: () => void;
  onAskAssistant: () => void;
}) {
  const analysis = (caseAnalysis?.analysis ?? "").trim();
  const sections = analysis ? caseAiSections(analysis) : [];
  const summary = caseAiSummary(sections);
  const severity = analysis ? caseAssessedSeverity(sections, analysis) : "";
  const nextStep = caseSuggestedNextStep(sections);
  const suggestedStatus = analysis ? statedRecommendation(analysis, "status") : null;
  const generatedAt = caseAnalysis?.created_at
    ? relativeTime(caseAnalysis.created_at) || formatTimestamp(caseAnalysis.created_at)
    : "";
  const sourceLabel = caseAnalysis
    ? [generatedAt ? `Generated ${generatedAt}` : "", caseAnalysis.model ?? ""]
        .filter(Boolean)
        .join(" · ")
    : "";

  return (
    <section
      aria-labelledby="case-ai-assessment-heading"
      className="rounded-xl border border-cyan-500/25 bg-cyan-500/[0.06] p-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          <Sparkles aria-hidden="true" className="h-4 w-4 text-cyan-400" />
          <h2
            id="case-ai-assessment-heading"
            className="text-base font-semibold tracking-tight text-slate-100"
          >
            AI assessment
          </h2>
          {sourceLabel && <span className="text-sm text-slate-500">{sourceLabel}</span>}
        </div>
        {suggestedStatus && (
          <EnterpriseStatusBadge value={suggestedStatus} size="compact">
            Suggests {formatLabel(suggestedStatus).toLowerCase()}
          </EnterpriseStatusBadge>
        )}
      </div>

      {!analysis && generatingAnalysis ? (
        <div className="mt-3 space-y-2" aria-busy="true" aria-label="Generating AI assessment">
          <div className="h-4 w-11/12 animate-pulse rounded bg-slate-800/70" />
          <div className="h-4 w-3/4 animate-pulse rounded bg-slate-800/70" />
        </div>
      ) : summary.length > 1 ? (
        <ul className="mt-3 max-w-5xl list-disc space-y-1 pl-5 text-sm leading-6 text-slate-200 marker:text-slate-500">
          {summary.map((item, index) => (
            <li key={index}>{item}</li>
          ))}
        </ul>
      ) : (
        <p className="mt-3 max-w-5xl text-sm leading-6 text-slate-200">
          {summary[0] || "No AI analysis has been generated for this case yet."}
        </p>
      )}

      {(nextStep || severity) && (
        <div className={cx("mt-4 grid gap-3", nextStep && severity && "md:grid-cols-2")}>
          {nextStep && (
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2.5">
              <div className="text-xs font-medium text-slate-500">Suggested next step</div>
              <div className="mt-1 text-sm font-medium text-slate-100">{nextStep}</div>
            </div>
          )}
          {severity && (
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2.5">
              <div className="text-xs font-medium text-slate-500">Assessed severity</div>
              <div className="mt-1 text-sm text-slate-200">{severity}</div>
            </div>
          )}
        </div>
      )}

      {generatingAnalysis && (
        <p className="mt-3 text-sm text-slate-400" role="status">
          {analysis
            ? "A new analysis is being generated in the background."
            : "The analysis is being generated in the background. This can take a minute."}
        </p>
      )}

      <div className="mt-4 flex flex-wrap items-center gap-2">
        {analysis && (
          <EnterpriseButton tone="secondary" size="xs" onClick={onOpenAnalysis}>
            Full analysis
          </EnterpriseButton>
        )}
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
            tone={analysis ? "ghost" : "primary"}
            size="xs"
            disabled={generatingAnalysis}
            onClick={onGenerate}
            icon={
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 ${generatingAnalysis ? "animate-spin" : ""}`}
              />
            }
          >
            {generatingAnalysis
              ? "Generating..."
              : analysis
                ? "Regenerate AI analysis"
                : "Generate AI analysis"}
          </EnterpriseButton>
        )}
      </div>
    </section>
  );
}

function CaseTimelineList({
  items,
  compact = false,
}: {
  items: CaseTimelineItem[];
  compact?: boolean;
}) {
  return (
    <ol className="space-y-4">
      {items.map((item, index) => (
        <li
          key={`${item.event_type}-${item.reference_id ?? "event"}-${index}`}
          className="grid grid-cols-[0.625rem_minmax(0,1fr)] gap-3"
        >
          <span
            aria-hidden="true"
            className={cx("mt-1.5 h-2.5 w-2.5 rounded-full border", timelineEventClass(item.event_type))}
          />
          <div className="min-w-0">
            <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
              <span className="text-sm font-medium text-slate-100">{item.title}</span>
              <time
                className="text-xs text-slate-500"
                dateTime={item.timestamp ?? undefined}
                title={formatTimestamp(item.timestamp)}
              >
                {compact
                  ? relativeTime(item.timestamp) || formatTimestamp(item.timestamp)
                  : formatTimestamp(item.timestamp)}
              </time>
            </div>
            {item.actor && (
              <div className="mt-0.5 text-xs text-slate-500">
                by {displayCaseGeneratedBy(item.actor)}
              </div>
            )}
            {!compact && item.description && (
              <p className="mt-1.5 line-clamp-4 whitespace-pre-wrap text-sm leading-6 text-slate-300">
                {item.description}
              </p>
            )}
            {!compact && (item.status || item.severity) && (
              <div className="mt-2 flex flex-wrap gap-1.5">
                {item.status && (
                  <EnterpriseStatusBadge value={item.status} size="compact">
                    Status {formatLabel(item.status).toLowerCase()}
                  </EnterpriseStatusBadge>
                )}
                {item.severity && (
                  <EnterpriseSeverityBadge value={item.severity} size="compact" />
                )}
              </div>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}

function AuditValue({ label, value }: { label: string; value: string | null }) {
  return (
    <div className={cx(SOC_CONTROL_CLASSES.panel, "min-w-0 p-3")}>
      <div className="text-xs text-slate-500">{label}</div>
      <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-words font-mono text-xs leading-5 text-slate-300">
        {value ?? "-"}
      </pre>
    </div>
  );
}

function CaseAuditList({ events }: { events: CaseAudit[] }) {
  return (
    <ul className="divide-y divide-slate-800">
      {events.map((event) => (
        <li key={event.id} className="py-3 first:pt-0 last:pb-0">
          <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
            <span className="text-sm font-medium text-slate-100">
              {formatLabel(event.event_type)}
            </span>
            <time className="text-xs text-slate-500" dateTime={event.created_at ?? undefined}>
              {formatTimestamp(event.created_at)}
            </time>
          </div>
          <div className="mt-0.5 text-xs text-slate-500">by {event.created_by ?? "unknown"}</div>
          {event.comment && (
            <p className="mt-1.5 whitespace-pre-wrap text-sm leading-6 text-slate-300">
              {event.comment}
            </p>
          )}
          {(event.old_value || event.new_value) && (
            <details className="mt-2">
              <summary
                className={cx(
                  "cursor-pointer rounded-sm text-sm text-cyan-400 hover:text-cyan-300",
                  SOC_CONTROL_CLASSES.focus
                )}
              >
                Show the change
              </summary>
              <div className="mt-2 grid gap-2 md:grid-cols-2">
                <AuditValue label="Before" value={event.old_value} />
                <AuditValue label="After" value={event.new_value} />
              </div>
            </details>
          )}
        </li>
      ))}
    </ul>
  );
}

function CaseIncidentTable({ incidents }: { incidents: CaseIncident[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[46rem] text-left text-sm">
        <thead className="border-b border-slate-800 text-xs text-slate-500">
          <tr>
            {["ID", "Rule", "Status", "Risk", "Level", "Priority", "Detected"].map((heading) => (
              <th key={heading} scope="col" className="py-2 pr-4 font-medium">
                {heading}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/70">
          {incidents.map((incident) => (
            <tr key={incident.id}>
              <td className="py-2.5 pr-4">
                <Link
                  href={`/incidents/${incident.id}`}
                  className={cx(
                    "rounded-sm font-mono text-cyan-400 hover:text-cyan-300",
                    SOC_CONTROL_CLASSES.focus
                  )}
                >
                  #{incident.id}
                </Link>
              </td>
              <td className="max-w-md py-2.5 pr-4 text-slate-200">{incident.rule ?? "-"}</td>
              <td className="py-2.5 pr-4">
                <EnterpriseStatusBadge value={incident.status ?? "NEW"} size="compact" />
              </td>
              <td className="py-2.5 pr-4">
                <IncidentRiskScore score={incident.risk_score} />
              </td>
              <td className="py-2.5 pr-4 font-mono text-slate-300">{incident.level ?? "-"}</td>
              <td className="py-2.5 pr-4 text-slate-300">
                {formatLabel(incident.recommended_priority)}
              </td>
              <td className="whitespace-nowrap py-2.5 pr-4 text-slate-400">
                {incident.timestamp_local ?? formatTimestamp(incident.timestamp)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function CaseActionRow({
  action,
  canOperate,
  updating,
  onStatusChange,
  onPriorityChange,
}: {
  action: CaseAction;
  canOperate: boolean;
  updating: boolean;
  onStatusChange: (value: string) => void;
  onPriorityChange: (value: string) => void;
}) {
  const meta = [
    action.created_by ? `Created by ${action.created_by}` : null,
    action.created_at ? formatTimestamp(action.created_at) : null,
    action.due_at ? `due ${formatTimestamp(action.due_at)}` : null,
    action.completed_at ? `completed ${formatTimestamp(action.completed_at)}` : null,
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <li className="py-4 first:pt-0 last:pb-0">
      <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold text-slate-100">{action.title}</h3>
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
            <EnterpriseStatusBadge value={action.status} size="compact">
              {formatLabel(action.status)}
            </EnterpriseStatusBadge>
            <EnterpriseBadge
              tone={severityTone(action.priority)}
              size="compact"
              aria-label={`Priority: ${action.priority}`}
            >
              {formatLabel(action.priority)}
            </EnterpriseBadge>
            <EnterpriseBadge tone="neutral" size="compact">
              {formatLabel(action.category)}
            </EnterpriseBadge>
          </div>
          {action.description && (
            <p className="mt-2 text-sm leading-6 text-slate-300">{action.description}</p>
          )}
          {meta && <p className="mt-2 text-xs text-slate-500">{meta}</p>}
        </div>

        {canOperate && (
          <div className="flex shrink-0 gap-2">
            <label className="sr-only" htmlFor={`case-action-${action.id}-status`}>
              Status of {action.title}
            </label>
            <select
              id={`case-action-${action.id}-status`}
              value={action.status}
              disabled={updating}
              onChange={(event) => onStatusChange(event.target.value)}
              className={cx(CASE_COMPACT_SELECT_CLASS, "w-36")}
            >
              {ACTION_STATUS_VALUES.map((value) => (
                <option key={value} value={value}>
                  {formatLabel(value)}
                </option>
              ))}
            </select>
            <label className="sr-only" htmlFor={`case-action-${action.id}-priority`}>
              Priority of {action.title}
            </label>
            <select
              id={`case-action-${action.id}-priority`}
              value={action.priority}
              disabled={updating}
              onChange={(event) => onPriorityChange(event.target.value)}
              className={cx(CASE_COMPACT_SELECT_CLASS, "w-28")}
            >
              {SEVERITY_VALUES.map((value) => (
                <option key={value} value={value}>
                  {formatLabel(value)}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>
    </li>
  );
}

function CaseClosureReadiness({
  caseClosure,
  onOpenActions,
}: {
  caseClosure: CaseClosureResponse | null;
  onOpenActions: () => void;
}) {
  if (!caseClosure) return null;

  if (caseClosure.ready_to_close) {
    return (
      <div
        role="status"
        className="flex items-start gap-3 rounded-xl border border-emerald-800/70 bg-emerald-950/30 p-4"
      >
        <CheckCircle2 aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" />
        <p className="text-sm leading-6 text-emerald-100">
          Ready to close. The checklist is complete and approved, and no actions are open.
        </p>
      </div>
    );
  }

  return (
    <div className="flex items-start gap-3 rounded-xl border border-amber-800/70 bg-amber-950/25 p-4">
      <AlertTriangle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
      <div className="min-w-0">
        <p className="text-sm font-medium text-amber-100">This case cannot be closed yet.</p>
        {caseClosure.missing_items.length > 0 && (
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm leading-6 text-slate-200 marker:text-amber-500/70">
            {caseClosure.missing_items.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        )}
        {caseClosure.open_action_count > 0 && (
          <p className="mt-2 text-sm text-slate-300">
            {caseClosure.open_action_count} action
            {caseClosure.open_action_count === 1 ? " is" : "s are"} still open.{" "}
            <EnterpriseTextButton onClick={onOpenActions}>Review actions</EnterpriseTextButton>
          </p>
        )}
      </div>
    </div>
  );
}

function CaseClosureSummary({ checklist }: { checklist: CaseClosureChecklist | null }) {
  if (!checklist) {
    return <p className="text-sm text-slate-500">No closure checklist has been recorded yet.</p>;
  }

  const facts: EnterpriseFact[] = [
    { label: "Decision", value: formatLabel(checklist.closure_decision) },
    { label: "Final severity", value: formatLabel(checklist.final_severity) },
    { label: "Root cause", value: checklist.root_cause || "-" },
    { label: "Evidence reviewed", value: checklist.evidence_reviewed || "-" },
    { label: "Actions summary", value: checklist.actions_summary || "-" },
    { label: "Residual risk", value: checklist.residual_risk || "-" },
    { label: "Closure reason", value: checklist.closure_reason || "-" },
    {
      label: "Approval",
      value: checklist.closure_approved
        ? `Approved by ${checklist.closure_approved_by ?? "unknown"} · ${formatTimestamp(checklist.closure_approved_at)}`
        : "Not approved",
    },
    {
      label: "Last saved",
      value: checklist.reviewed_by
        ? `${checklist.reviewed_by} · ${formatTimestamp(checklist.reviewed_at)}`
        : "-",
    },
  ];

  return (
    <>
      <p className="mb-4 text-sm text-slate-500">
        Read-only: your role can review the checklist but not change it.
      </p>
      <EnterpriseFactList facts={facts} />
    </>
  );
}

function CaseOverviewTab({
  caseData,
  incidents,
  caseTimeline,
  caseClosure,
  actionCount,
  openActionCount,
  canOperate,
  playbookRecommendations,
  playbookRecommendationsLoading,
  onSelectTab,
  onEditWorkflow,
}: {
  caseData: IncidentCase;
  incidents: CaseIncident[];
  caseTimeline: CaseTimelineItem[];
  caseClosure: CaseClosureResponse | null;
  actionCount: number;
  openActionCount: number;
  canOperate: boolean;
  playbookRecommendations: RecommendedPlaybooksResponse | null;
  playbookRecommendationsLoading: boolean;
  onSelectTab: (tab: CaseTabId) => void;
  onEditWorkflow: () => void;
}) {
  const story = byTimestamp(incidents, (incident) => incident.timestamp).slice(0, 6);
  const withDate = spansSeveralDays(story.map((incident) => incident.timestamp));
  const recent = caseTimeline.slice(-5).reverse();
  const missing = caseClosure?.missing_items ?? [];
  const topPlaybook = playbookRecommendations?.recommendations?.[0] ?? null;
  const severity = caseData.severity_review ?? caseData.severity;

  const facts: EnterpriseFact[] = [
    {
      label: "Host",
      value: caseData.agent ? (
        <Link
          href={`/incidents?host=${encodeURIComponent(caseData.agent)}`}
          className="text-cyan-400 hover:text-cyan-300"
        >
          {caseData.agent}
        </Link>
      ) : (
        "unknown"
      ),
      mono: true,
    },
    {
      label: "Owner",
      value: caseData.owner ?? <span className="text-amber-300">Unassigned</span>,
    },
    { label: "Assignee", value: caseData.assignee ?? "Unassigned" },
    {
      label: "Severity",
      value: severity ? <EnterpriseSeverityBadge value={severity} size="compact" /> : "-",
    },
    {
      label: "SLA",
      value: caseData.sla_due_at
        ? `${formatLabel(caseData.sla_status ?? "NOT_SET")} · due ${formatTimestamp(caseData.sla_due_at)}`
        : "No due date",
    },
    { label: "Correlation", value: formatLabel(caseData.correlation_type) },
    { label: "Group key", value: caseData.group_key, mono: true },
    {
      label: "Opened",
      value: `${formatTimestamp(caseData.created_at)}${caseData.created_by ? ` by ${caseData.created_by}` : ""}`,
    },
    { label: "Updated", value: formatTimestamp(caseData.updated_at) },
    {
      label: "Last review",
      value: caseData.last_reviewed_by
        ? `${caseData.last_reviewed_by} · ${formatTimestamp(caseData.last_reviewed_at)}`
        : "Not reviewed yet",
    },
    ...(caseData.status_reason ? [{ label: "Status reason", value: caseData.status_reason }] : []),
  ];

  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
      <div className="min-w-0 space-y-5">
        <EnterpriseSection title="What happened" description="Linked incidents in time order.">
          {story.length === 0 ? (
            <p className="text-sm text-slate-500">No incidents are linked to this case.</p>
          ) : (
            <ol className="divide-y divide-slate-800">
              {story.map((incident) => (
                <li
                  key={incident.id}
                  className="grid grid-cols-[auto_3.5rem_minmax(0,1fr)_auto] items-center gap-3 py-2 first:pt-0 last:pb-0"
                >
                  <time
                    className="font-mono text-xs tabular-nums text-slate-500"
                    dateTime={incident.timestamp ?? undefined}
                  >
                    {shortTime(incident.timestamp, withDate)}
                  </time>
                  <Link
                    href={`/incidents/${incident.id}`}
                    className={cx(
                      "rounded-sm font-mono text-sm text-cyan-400 hover:text-cyan-300",
                      SOC_CONTROL_CLASSES.focus
                    )}
                  >
                    #{incident.id}
                  </Link>
                  <span className="truncate text-sm text-slate-200" title={incident.rule ?? undefined}>
                    {incident.rule ?? "-"}
                  </span>
                  <IncidentRiskScore score={incident.risk_score} />
                </li>
              ))}
            </ol>
          )}
          {incidents.length > 0 && (
            <div className="mt-4">
              <EnterpriseTextButton onClick={() => onSelectTab("incidents")}>
                {incidents.length > story.length
                  ? `Show all ${incidents.length} linked incidents`
                  : "Open linked incidents"}
              </EnterpriseTextButton>
            </div>
          )}
        </EnterpriseSection>

        <EnterpriseSection title="Recent activity">
          {recent.length === 0 ? (
            <p className="text-sm text-slate-500">No activity recorded yet.</p>
          ) : (
            <CaseTimelineList items={recent} compact />
          )}
          <div className="mt-4">
            <EnterpriseTextButton onClick={() => onSelectTab("activity")}>
              Open the full timeline
            </EnterpriseTextButton>
          </div>
        </EnterpriseSection>
      </div>

      <div className="min-w-0 space-y-5">
        <EnterpriseSection
          title="Case facts"
          actions={
            canOperate ? (
              <EnterpriseButton tone="ghost" size="xs" onClick={onEditWorkflow}>
                Edit
              </EnterpriseButton>
            ) : null
          }
        >
          <EnterpriseFactList facts={facts} />
        </EnterpriseSection>

        <EnterpriseSection title="Closure readiness">
          {!caseClosure ? (
            <p className="text-sm text-slate-500">Closure status is unavailable.</p>
          ) : caseClosure.ready_to_close ? (
            <p className="flex items-start gap-2 text-sm text-emerald-300">
              <CheckCircle2 aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
              Ready to close.
            </p>
          ) : (
            <>
              <p className="flex items-start gap-2 text-sm text-amber-300">
                <AlertTriangle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
                {missing.length
                  ? `${missing.length} requirement${missing.length === 1 ? "" : "s"} missing before closure.`
                  : "Not ready to close yet."}
              </p>
              {missing.length > 0 && (
                <ul className="mt-2 list-disc space-y-1 pl-5 text-sm leading-6 text-slate-300 marker:text-slate-600">
                  {missing.slice(0, 4).map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                  {missing.length > 4 && (
                    <li className="list-none text-slate-500">and {missing.length - 4} more</li>
                  )}
                </ul>
              )}
            </>
          )}
          <p className="mt-3 text-sm text-slate-400">
            Actions: {openActionCount} open of {actionCount}
          </p>
          <div className="mt-3">
            <EnterpriseTextButton onClick={() => onSelectTab("closure")}>
              Review closure
            </EnterpriseTextButton>
          </div>
        </EnterpriseSection>

        {canOperate && (
          <EnterpriseSection title="Recommended playbook">
            {playbookRecommendationsLoading ? (
              <div
                className="h-12 animate-pulse rounded-md bg-slate-800/60"
                aria-label="Loading playbooks"
              />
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
              <EnterpriseTextButton onClick={() => onSelectTab("response")}>
                {topPlaybook ? "Review in Response" : "Find playbooks in Response"}
              </EnterpriseTextButton>
            </div>
          </EnterpriseSection>
        )}
      </div>
    </div>
  );
}

function CaseAiTab({
  caseData,
  caseAnalysis,
  generatingAnalysis,
  canOperate,
  currentUser,
  onGenerate,
}: {
  caseData: IncidentCase;
  caseAnalysis: CaseAIAnalysis | null;
  generatingAnalysis: boolean;
  canOperate: boolean;
  currentUser: AuthUser | null;
  onGenerate: () => void;
}) {
  const analysis = (caseAnalysis?.analysis ?? "").trim();
  const sections = analysis ? caseAiSections(analysis) : [];
  const cut = analysis ? caseAnalysisLooksCut(analysis, sections) : false;
  const statedStatus = analysis ? statedRecommendation(analysis, "status") : null;
  const statedSeverity = analysis ? statedRecommendation(analysis, "severity") : null;
  const provenance: EnterpriseFact[] = caseAnalysis
    ? [
        { label: "Model", value: caseAnalysis.model || "unknown", mono: true },
        { label: "Generated by", value: displayCaseGeneratedBy(caseAnalysis.created_by) },
        { label: "Generated", value: formatTimestamp(caseAnalysis.created_at) },
        {
          label: "Suggested status",
          value: statedStatus ? formatLabel(statedStatus) : "Not stated",
        },
        {
          label: "Suggested severity",
          value: statedSeverity ? formatLabel(statedSeverity) : "Not stated",
        },
      ]
    : [];

  return (
    <div className="space-y-5">
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="min-w-0 space-y-5">
          <EnterpriseSection
            title="Case analysis"
            description="Written by the AI model from the linked incidents. Advisory only: verify it against the evidence."
          >
            {cut && (
              <p
                className="mb-4 rounded-lg border border-amber-800/70 bg-amber-950/25 px-3 py-2 text-sm leading-6 text-amber-100"
                role="status"
              >
                The answer stops mid-sentence, before the operational recommendation. It was
                probably cut off by the model&apos;s output limit.
                {canOperate ? " Generate it again to get the full analysis." : ""}
              </p>
            )}
            {sections.length > 0 ? (
              <CaseAiAnalysisBoundary
                resetKey={caseAnalysis?.id ?? null}
                fallback={<CaseAiAnalysisFallback analysis={analysis} />}
              >
                <AiSectionList sections={sections} />
              </CaseAiAnalysisBoundary>
            ) : (
              <p className="text-sm text-slate-500">
                No AI analysis has been generated for this case yet.
              </p>
            )}
          </EnterpriseSection>

          {analysis && (
            <EnterpriseDisclosure
              title="Original AI output"
              description="The model's answer exactly as it was stored."
            >
              <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words font-mono text-xs leading-5 text-slate-300">
                {analysis}
              </pre>
            </EnterpriseDisclosure>
          )}
        </div>

        <div className="min-w-0 space-y-5">
          <EnterpriseSection
            title="About this analysis"
            description="A person must approve every status, severity or closure change."
          >
            {generatingAnalysis && (
              <p className="mb-3 text-sm text-slate-400" role="status">
                Generating in the background...
              </p>
            )}
            {provenance.length > 0 ? (
              <EnterpriseFactList facts={provenance} />
            ) : (
              <p className="text-sm text-slate-500">Not generated yet.</p>
            )}
            {canOperate && (
              <div className="mt-4">
                <EnterpriseButton
                  tone="secondary"
                  size="xs"
                  disabled={generatingAnalysis}
                  onClick={onGenerate}
                  icon={
                    <RefreshCw
                      aria-hidden="true"
                      className={`h-3.5 w-3.5 ${generatingAnalysis ? "animate-spin" : ""}`}
                    />
                  }
                >
                  {caseAnalysis ? "Regenerate AI analysis" : "Generate AI analysis"}
                </EnterpriseButton>
              </div>
            )}
          </EnterpriseSection>
        </div>
      </div>

      <div id={CASE_ASSISTANT_ANCHOR} className="scroll-mt-6">
        <ContextualAssistantPanel
          scope="case"
          targetId={caseData.id}
          targetLabel={`Case #${caseData.id}`}
          userRole={currentUser?.role}
        />
      </div>
    </div>
  );
}

export default function CaseDetailPage() {
  const params = useParams();
  const caseId = String(params.id);

  return <CaseDetailPageContent key={caseId} caseId={caseId} />;
}

function CaseDetailPageContent({ caseId }: { caseId: string }) {
  const caseReportId = reportId(caseId);

  const [caseData, setCaseData] = useState<IncidentCase | null>(null);
  const [incidents, setIncidents] = useState<CaseIncident[]>([]);
  const [caseAnalysis, setCaseAnalysis] = useState<CaseAIAnalysis | null>(null);
  const [auditTrail, setAuditTrail] = useState<CaseAudit[]>([]);
  const [caseActions, setCaseActions] = useState<CaseAction[]>([]);
  const [caseClosure, setCaseClosure] = useState<CaseClosureResponse | null>(null);
  const [closureSemanticContext, setClosureSemanticContext] =
    useState<CaseClosureSemanticContextResponse | null>(null);
  const [loadingClosureSemanticContext, setLoadingClosureSemanticContext] =
    useState(true);
  const [closureSemanticContextError, setClosureSemanticContextError] =
    useState<string | null>(null);
  const [playbookRecommendations, setPlaybookRecommendations] =
    useState<RecommendedPlaybooksResponse | null>(null);
  const [loadingPlaybookRecommendations, setLoadingPlaybookRecommendations] =
    useState(true);
  const [playbookRecommendationsError, setPlaybookRecommendationsError] =
    useState<string | null>(null);
  const [playbookGenerationStatus, setPlaybookGenerationStatus] =
    useState<AiGenerationStatus>("idle");
  const playbookGenerationActiveRef = useRef(false);
  const [caseTimeline, setCaseTimeline] = useState<CaseTimelineItem[]>([]);
  const [timelineExpanded, setTimelineExpanded] = useState(false);
  const [auditTrailExpanded, setAuditTrailExpanded] = useState(false);
  const [relatedIncidentsExpanded, setRelatedIncidentsExpanded] = useState(false);
  const [closureForm, setClosureForm] = useState<ClosureForm>({
    root_cause: "",
    evidence_reviewed: "",
    actions_summary: "",
    closure_reason: "",
    closure_decision: "RESOLVED",
    final_severity: "LOW",
    residual_risk: "",
    closure_approved: false,
    closure_approved_by: "",
  });
  const [savingClosureChecklist, setSavingClosureChecklist] = useState(false);
  const [actionForm, setActionForm] = useState<ActionForm>({
    title: "",
    description: "",
    category: "INVESTIGATION",
    priority: "MEDIUM",
    due_at: "",
  });
  const [creatingAction, setCreatingAction] = useState(false);
  const [updatingActionId, setUpdatingActionId] = useState<number | null>(null);
  const [aiActionSuggestions, setAiActionSuggestions] = useState<
    CaseActionSuggestion[]
  >([]);
  const [generatingSuggestions, setGeneratingSuggestions] = useState(false);
  const [suggestionError, setSuggestionError] = useState<string | null>(null);
  const [creatingSuggestionIndex, setCreatingSuggestionIndex] = useState<
    number | null
  >(null);
  const [workflowForm, setWorkflowForm] = useState<WorkflowForm>({
    owner: "",
    assignee: "",
    status: "OPEN",
    severity: "LOW",
    sla_due_at: "",
    status_reason: "",
  });
  const [generatingAnalysis, setGeneratingAnalysis] = useState(false);
  const [savingWorkflow, setSavingWorkflow] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [quickActionRunning, setQuickActionRunning] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [workflowEditorOpen, setWorkflowEditorOpen] = useState(false);
  const [tab, setTab] = useState<CaseTabId>("overview");
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const canOperate =
    currentUser?.role === "ADMIN" || currentUser?.role === "ANALYST";

  function assertCanOperate() {
    if (canOperate) return true;

    setError("Read-only access: your role can review this case but cannot modify it.");
    return false;
  }

  const currentUsername = currentUser?.username || "local_analyst";

  const loadClosureSemanticContext = useCallback(async () => {
    try {
      const context = await fetchCaseClosureSemanticContext(caseId);
      setClosureSemanticContext(context);
    } catch (err) {
      setClosureSemanticContextError(
        err instanceof Error ? err.message : "Unknown semantic memory error"
      );
      setClosureSemanticContext(null);
    } finally {
      setLoadingClosureSemanticContext(false);
    }
  }, [caseId]);

  const refreshClosureSemanticContext = useCallback(async () => {
    setLoadingClosureSemanticContext(true);
    setClosureSemanticContextError(null);
    await loadClosureSemanticContext();
  }, [loadClosureSemanticContext]);

  const generatePlaybookRecommendations = useCallback(async () => {
    if (playbookGenerationActiveRef.current) return;
    playbookGenerationActiveRef.current = true;
    setPlaybookGenerationStatus("queued");
    setPlaybookRecommendationsError(null);
    await new Promise((resolve) => window.setTimeout(resolve, 0));
    setPlaybookGenerationStatus("running");
    try {
      const response = await generateCaseRecommendedPlaybooks(caseId);
      setPlaybookRecommendations(response);
      setPlaybookGenerationStatus("completed");
    } catch (err) {
      setPlaybookRecommendationsError(
        err instanceof Error ? err.message : "Playbook generation failed"
      );
      setPlaybookGenerationStatus("failed");
    } finally {
      playbookGenerationActiveRef.current = false;
    }
  }, [caseId]);

  const loadCase = useCallback(async () => {
    try {
      setError(null);

      const [
        caseResponse,
        incidentsResponse,
        analysisResponse,
        auditResponse,
        actionsResponse,
        closureResponse,
        timelineResponse,
        latestAnalysisJob,
        latestSuggestionsJob,
      ] = await Promise.all([
        fetchCase(caseId),
        fetchCaseIncidents(caseId),
        fetchCaseAnalysis(caseId),
        fetchCaseAudit(caseId),
        fetchCaseActions(caseId),
        fetchCaseClosure(caseId),
        fetchCaseTimeline(caseId),
        fetchLatestCaseGenerationJob(caseId, "analysis").catch(() => null),
        fetchLatestCaseGenerationJob(caseId, "action-suggestions").catch(() => null),
      ]);

      setCaseData(caseResponse);
      setWorkflowForm(workflowFormFromCase(caseResponse));
      setIncidents(incidentsResponse);
      setCaseAnalysis(
        latestAnalysisJob?.status === "SUCCESS"
          ? caseAnalysisFromJob(latestAnalysisJob)
          : analysisResponse
      );
      setAuditTrail(auditResponse);
      setCaseActions(actionsResponse);
      if (latestSuggestionsJob?.status === "SUCCESS") {
        setAiActionSuggestions(actionSuggestionsFromJob(latestSuggestionsJob));
      }
      setCaseClosure(closureResponse);
      setClosureForm(closureFormFromResponse(closureResponse));
      setCaseTimeline(timelineResponse.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
    }
  }, [caseId]);

  async function refreshCaseActivity() {
    const [auditResponse, timelineResponse, closureResponse] = await Promise.all([
      fetchCaseAudit(caseId),
      fetchCaseTimeline(caseId),
      fetchCaseClosure(caseId),
    ]);

    setAuditTrail(auditResponse);
    setCaseTimeline(timelineResponse.items || []);
    setCaseClosure(closureResponse);
  }

  async function refreshCase() {
    setRefreshing(true);
    try {
      await loadCase();
    } finally {
      setRefreshing(false);
    }
  }

  const selectTab = useCallback((next: string) => {
    if (!isCaseTab(next)) return;
    setTab(next);
    const url = `${window.location.pathname}${window.location.search}${
      next === "overview" ? "" : `#${next}`
    }`;
    window.history.replaceState(window.history.state, "", url);
  }, []);

  const askAssistant = useCallback(() => {
    selectTab("ai");
    window.setTimeout(() => {
      const anchor = document.getElementById(CASE_ASSISTANT_ANCHOR);
      anchor?.scrollIntoView({ behavior: "smooth", block: "start" });
      anchor?.querySelector<HTMLElement>("textarea, input")?.focus({ preventScroll: true });
    }, 50);
  }, [selectTab]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      const fromHash = window.location.hash.replace("#", "");
      if (isCaseTab(fromHash)) setTab(fromHash);
    }, 0);

    return () => window.clearTimeout(timer);
  }, []);

  function openWorkflowEditor() {
    if (caseData) setWorkflowForm(workflowFormFromCase(caseData));
    setError(null);
    setWorkflowEditorOpen(true);
  }

  function closeWorkflowEditor() {
    if (caseData) setWorkflowForm(workflowFormFromCase(caseData));
    setWorkflowEditorOpen(false);
  }

  async function saveWorkflowFromEditor() {
    if (await handleSaveWorkflow()) setWorkflowEditorOpen(false);
  }

  async function runCaseActionSuggestionGeneration() {
    try {
      setGeneratingSuggestions(true);
      setSuggestionError(null);
      setError(null);

      const suggestions = await generateCaseActionSuggestions(caseId);
      setAiActionSuggestions(suggestions);
    } catch (err) {
      setSuggestionError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setGeneratingSuggestions(false);
    }
  }

  async function handleGenerateActionSuggestions() {
    if (!assertCanOperate()) return;

    await runCaseActionSuggestionGeneration();
  }

  async function handleCreateActionFromSuggestion(
    suggestion: CaseActionSuggestion,
    index: number
  ) {
    const title = suggestion.title.trim();

    if (!title) {
      setError("Suggested action title cannot be empty");
      return;
    }

    try {
      setCreatingSuggestionIndex(index);
      setError(null);

      await createCaseAction(caseId, {
        title,
        description: suggestion.description || "",
        category: suggestion.category || "INVESTIGATION",
        priority: suggestion.priority || "MEDIUM",
        due_at: suggestion.suggested_due_at || "",
        created_by: currentUsername,
      });

      setAiActionSuggestions((current) =>
        current.filter((_, itemIndex) => itemIndex !== index)
      );

      setCaseActions(await fetchCaseActions(caseId));
      await refreshCaseActivity();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setCreatingSuggestionIndex(null);
    }
  }

  async function handleCreateAction() {
    if (!assertCanOperate()) return;

    const title = actionForm.title.trim();

    if (!title) {
      setError("Action title cannot be empty");
      return;
    }

    try {
      setCreatingAction(true);
      setError(null);

      await createCaseAction(caseId, {
        title,
        description: actionForm.description,
        category: actionForm.category,
        priority: actionForm.priority,
        due_at: actionForm.due_at
          ? new Date(actionForm.due_at).toISOString()
          : "",
        created_by: currentUsername,
      });

      setActionForm({
        title: "",
        description: "",
        category: "INVESTIGATION",
        priority: "MEDIUM",
        due_at: "",
      });

      setCaseActions(await fetchCaseActions(caseId));
      await refreshCaseActivity();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setCreatingAction(false);
    }
  }

  async function handleUpdateActionStatus(actionId: number, status: string) {
    if (!assertCanOperate()) return;

    try {
      setUpdatingActionId(actionId);
      setError(null);

      const updated = await updateCaseAction(caseId, actionId, {
        status,
        updated_by: currentUsername,
      });

      setCaseActions((current) =>
        current.map((action) => (action.id === updated.id ? updated : action))
      );

      await refreshCaseActivity();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setUpdatingActionId(null);
    }
  }

  async function handleUpdateActionPriority(actionId: number, priority: string) {
    if (!assertCanOperate()) return;

    try {
      setUpdatingActionId(actionId);
      setError(null);

      const updated = await updateCaseAction(caseId, actionId, {
        priority,
        updated_by: currentUsername,
      });

      setCaseActions((current) =>
        current.map((action) => (action.id === updated.id ? updated : action))
      );

      await refreshCaseActivity();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setUpdatingActionId(null);
    }
  }

  async function handleSaveClosureChecklist() {
    if (!assertCanOperate()) return;

    try {
      setSavingClosureChecklist(true);
      setError(null);

      const response = await updateCaseClosure(caseId, {
        ...closureForm,
        closure_approved_by: closureForm.closure_approved
          ? closureForm.closure_approved_by.trim() || currentUsername
          : "",
        reviewed_by: currentUsername,
      });

      setCaseClosure(response);
      setClosureForm(closureFormFromResponse(response));
      await refreshCaseActivity();
      if (canOperate) {
        void refreshClosureSemanticContext();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setSavingClosureChecklist(false);
    }
  }

  async function handleSaveWorkflow(): Promise<boolean> {
    if (!assertCanOperate()) return false;

    try {
      setSavingWorkflow(true);
      setError(null);

      const updatedCase = await updateCaseWorkflow(caseId, {
        owner: workflowForm.owner,
        assignee: workflowForm.assignee,
        status: workflowForm.status,
        severity: workflowForm.severity,
        sla_due_at: workflowForm.sla_due_at
          ? new Date(workflowForm.sla_due_at).toISOString()
          : "",
        status_reason: workflowForm.status_reason,
        reviewed_by: currentUsername,
      });

      setCaseData(updatedCase);
      setWorkflowForm(workflowFormFromCase(updatedCase));
      await refreshCaseActivity();
      return true;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
      return false;
    } finally {
      setSavingWorkflow(false);
    }
  }

  async function runCaseAnalysisGeneration() {
    try {
      setGeneratingAnalysis(true);
      setError(null);

      const result = await generateCaseAnalysis(caseId);
      setCaseAnalysis(result);
      void refreshCaseActivity().catch(() => undefined);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setGeneratingAnalysis(false);
    }
  }

  async function handleGenerateAnalysis() {
    if (!assertCanOperate()) return;

    await runCaseAnalysisGeneration();
  }

  async function handleCaseQuickAction(action: CaseQuickAction) {
    if (!caseData || !assertCanOperate()) {
      return;
    }

    try {
      setQuickActionRunning(action);
      setError(null);

      const nextWorkflow = {
        owner: workflowForm.owner,
        status: workflowForm.status,
        severity: workflowForm.severity,
        sla_due_at: workflowForm.sla_due_at
          ? new Date(workflowForm.sla_due_at).toISOString()
          : "",
        status_reason: workflowForm.status_reason,
        reviewed_by: currentUsername,
      };

      if (action === "ASSIGN_TO_ME") {
        nextWorkflow.owner = currentUsername;
        nextWorkflow.status_reason =
          workflowForm.status_reason ||
          "Case assigned through quick action.";
      }

      if (action === "START_INVESTIGATION") {
        nextWorkflow.owner = workflowForm.owner || currentUsername;
        nextWorkflow.status = "INVESTIGATING";
        nextWorkflow.status_reason =
          workflowForm.status_reason ||
          "Investigation started through quick action.";
      }

      if (action === "ESCALATE_CASE") {
        nextWorkflow.owner = workflowForm.owner || currentUsername;
        nextWorkflow.status = "ESCALATED";
        nextWorkflow.status_reason =
          workflowForm.status_reason ||
          "Case escalated through quick action.";
      }

      if (action === "CLOSE_CASE") {
        nextWorkflow.status = "CLOSED";
        nextWorkflow.status_reason =
          workflowForm.status_reason ||
          "Case closed through quick action after closure readiness review.";
      }

      const updatedCase = await updateCaseWorkflow(caseId, nextWorkflow);

      setCaseData(updatedCase);
      setWorkflowForm(workflowFormFromCase(updatedCase));
      await refreshCaseActivity();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setQuickActionRunning(null);
    }
  }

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

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadCase();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadCase]);

  useEffect(() => {
    if (!canOperate) {
      return;
    }

    let active = true;

    fetchCaseClosureSemanticContext(caseId)
      .then((context) => {
        if (active) {
          setClosureSemanticContext(context);
        }
      })
      .catch((err) => {
        if (active) {
          setClosureSemanticContextError(
            err instanceof Error ? err.message : "Unknown semantic memory error"
          );
          setClosureSemanticContext(null);
        }
      })
      .finally(() => {
        if (active) {
          setLoadingClosureSemanticContext(false);
        }
      });

    fetchCaseRecommendedPlaybooks(caseId)
      .then((response) => {
        if (active) {
          setPlaybookRecommendations(response);
        }
      })
      .catch((err) => {
        if (active) {
          setPlaybookRecommendations(null);
          setPlaybookRecommendationsError(
            err instanceof Error ? err.message : "Unknown playbook recommendation error"
          );
        }
      })
      .finally(() => {
        if (active) {
          setLoadingPlaybookRecommendations(false);
        }
      });

    return () => {
      active = false;
    };
  }, [canOperate, caseId]);

  useEffect(() => {
    let active = true;

    async function reattachGenerationJobs() {
      try {
        const [analysisJob, suggestionsJob] = await Promise.all([
          fetchLatestCaseGenerationJob(caseId, "analysis").catch(() => null),
          fetchLatestCaseGenerationJob(caseId, "action-suggestions").catch(() => null),
        ]);

        if (!active) return;

        if (analysisJob?.status === "SUCCESS") {
          setCaseAnalysis(caseAnalysisFromJob(analysisJob));
        } else if (isRunningCaseGenerationJob(analysisJob)) {
          setGeneratingAnalysis(true);
          waitForCaseGenerationJob(caseId, analysisJob)
            .then((job) => {
              if (!active) return;
              setCaseAnalysis(caseAnalysisFromJob(job));
            })
            .catch((err) => {
              if (!active) return;
              setError(err instanceof Error ? err.message : "Unknown error");
            })
            .finally(() => {
              if (active) setGeneratingAnalysis(false);
            });
        }

        if (suggestionsJob?.status === "SUCCESS") {
          setAiActionSuggestions(actionSuggestionsFromJob(suggestionsJob));
        } else if (isRunningCaseGenerationJob(suggestionsJob)) {
          setGeneratingSuggestions(true);
          setSuggestionError(null);
          waitForCaseGenerationJob(caseId, suggestionsJob)
            .then((job) => {
              if (!active) return;
              setAiActionSuggestions(actionSuggestionsFromJob(job));
            })
            .catch((err) => {
              if (!active) return;
              setSuggestionError(err instanceof Error ? err.message : "Unknown error");
            })
            .finally(() => {
              if (active) setGeneratingSuggestions(false);
            });
        }
      } catch (err) {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Unknown error");
      }
    }

    void reattachGenerationJobs();

    return () => {
      active = false;
    };
  }, [caseId]);

  const visibleTimeline = useMemo(() => {
    if (timelineExpanded) {
      return caseTimeline;
    }

    return caseTimeline.slice(-12);
  }, [caseTimeline, timelineExpanded]);

  const hiddenTimelineEvents = Math.max(
    caseTimeline.length - visibleTimeline.length,
    0
  );

  const visibleAuditTrail = useMemo(() => {
    if (auditTrailExpanded) {
      return auditTrail;
    }

    return auditTrail.slice(-10);
  }, [auditTrail, auditTrailExpanded]);

  const hiddenAuditEvents = Math.max(
    auditTrail.length - visibleAuditTrail.length,
    0
  );

  const visibleRelatedIncidents = useMemo(() => {
    if (relatedIncidentsExpanded) {
      return incidents;
    }

    return incidents.slice(-15);
  }, [incidents, relatedIncidentsExpanded]);

  const hiddenRelatedIncidents = Math.max(
    incidents.length - visibleRelatedIncidents.length,
    0
  );

  const openActionCount = useMemo(() => {
    return caseActions.filter(
      (action) => action.status !== "DONE" && action.status !== "CANCELLED"
    ).length;
  }, [caseActions]);

  const completedActionCount = useMemo(() => {
    return caseActions.filter((action) => action.status === "DONE").length;
  }, [caseActions]);

  const closureReady = Boolean(caseClosure?.ready_to_close);
  const governedRecommendations: GovernedRemediationRecommendation[] = [
    ...aiActionSuggestions.map((suggestion) => ({
      title: suggestion.title,
      description: suggestion.description || null,
      risk_level: suggestion.priority || null,
      reason: "Generated by case action suggestion workflow.",
    })),
    ...(caseAnalysis
      ? [
          {
            title: "Review Case AI analysis remediation guidance",
            description: caseAnalysis.analysis.slice(0, 500),
            risk_level: caseAnalysis.recommended_severity || null,
            reason: "Converted from Case AI analysis review.",
          },
        ]
      : []),
  ].filter((item) => item.title);

  const caseStatus = caseData?.status ?? "OPEN";
  const isTerminal = caseStatus === "CLOSED" || caseStatus === "FALSE_POSITIVE";
  const primaryStep: { label: string; onClick: () => void } | null =
    !caseData || isTerminal
      ? null
      : !caseData.owner
        ? { label: "Assign to me", onClick: () => void handleCaseQuickAction("ASSIGN_TO_ME") }
        : caseStatus === "OPEN" || caseStatus === "TRIAGED"
          ? {
              label: "Start investigation",
              onClick: () => void handleCaseQuickAction("START_INVESTIGATION"),
            }
          : closureReady
            ? { label: "Close case", onClick: () => void handleCaseQuickAction("CLOSE_CASE") }
            : { label: "Review closure", onClick: () => selectTab("closure") };

  const workflowMenuItems: EnterpriseMenuItem[] = [
    {
      label: "Edit workflow",
      hint: "Owner, assignee, status, severity and SLA",
      onSelect: openWorkflowEditor,
    },
    {
      label: "Assign to me",
      onSelect: () => void handleCaseQuickAction("ASSIGN_TO_ME"),
      disabled: isTerminal || caseData?.owner === currentUsername,
    },
    {
      label: "Start investigation",
      onSelect: () => void handleCaseQuickAction("START_INVESTIGATION"),
      disabled: isTerminal || caseStatus === "INVESTIGATING",
    },
    {
      label: "Escalate case",
      hint: "Move the case to senior review",
      onSelect: () => void handleCaseQuickAction("ESCALATE_CASE"),
      disabled: isTerminal || caseStatus === "ESCALATED",
    },
    {
      label: "Close case",
      hint: closureReady
        ? "All closure requirements are met"
        : "Complete the closure checklist first",
      onSelect: () => void handleCaseQuickAction("CLOSE_CASE"),
      disabled: isTerminal || !closureReady,
    },
  ];

  function downloadReport(href: string, filename: string) {
    downloadBackendFile(href, filename).catch((reportError) => alert(reportError.message));
  }

  const exportMenuItems: EnterpriseMenuItem[] = [
    {
      label: "Executive PDF",
      hint: "Summary, risk, actions and closure readiness",
      onSelect: () =>
        downloadReport(
          `/reports/cases/${caseId}/executive-pdf`,
          `case-${caseReportId}-executive-ai-soc-report.pdf`
        ),
    },
    {
      label: "Analyst evidence pack",
      hint: "Markdown: alerts, actions, audit trail and closure evidence",
      onSelect: () =>
        downloadReport(
          `/reports/cases/${caseId}/evidence-pack?format=markdown`,
          `case-${caseReportId}-evidence-pack.md`
        ),
    },
    {
      label: "Case report",
      hint: "Markdown, for review, notes and ticketing",
      onSelect: () =>
        downloadReport(
          `/reports/cases/${caseId}?format=markdown`,
          `case-${caseReportId}-enterprise-report.md`
        ),
    },
    {
      label: "Case data",
      hint: "JSON, for automation and integrations",
      onSelect: () =>
        downloadReport(
          `/reports/cases/${caseId}?format=json`,
          `case-${caseReportId}-enterprise-report.json`
        ),
    },
  ];

  const tabs: EnterpriseTabItem[] = [
    { id: "overview", label: "Overview" },
    { id: "ai", label: "AI analysis" },
    { id: "incidents", label: "Incidents", count: incidents.length },
    { id: "graph", label: "Graph" },
    { id: "actions", label: "Actions", count: openActionCount },
    { id: "response", label: "Response" },
    { id: "closure", label: "Closure" },
    { id: "activity", label: "Activity", count: caseTimeline.length },
  ];

  return (
    <AppShell padding="compact">
      <EnterprisePageHeader
        breadcrumbs={
          <EnterpriseBreadcrumbs
            items={[
              { label: "Cases", href: "/cases" },
              { label: `Case #${caseId}` },
            ]}
          />
        }
        title={caseData?.title?.trim() || `Case #${caseId}`}
        density="compact"
        metadata={
          caseData ? (
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <CaseSeverityRisk
                severity={caseData.severity_review ?? caseData.severity}
                score={caseData.risk_score}
              />
              <EnterpriseStatusBadge value={caseStatus} size="compact">
                {formatLabel(caseStatus)}
              </EnterpriseStatusBadge>
              {caseData.sla_status && caseData.sla_status !== "NOT_SET" && (
                <EnterpriseBadge tone={slaTone(caseData.sla_status)} size="compact">
                  SLA {formatLabel(caseData.sla_status).toLowerCase()}
                </EnterpriseBadge>
              )}
              {caseData.agent && (
                <Link
                  href={`/incidents?host=${encodeURIComponent(caseData.agent)}`}
                  title="Show incidents for this host"
                  className={cx(
                    "inline-flex h-6 items-center gap-1 rounded-md border border-slate-700 px-2 font-mono text-xs text-slate-300 hover:border-slate-500 hover:text-slate-100",
                    SOC_CONTROL_CLASSES.focus
                  )}
                >
                  <Server aria-hidden="true" className="h-3 w-3" />
                  {caseData.agent}
                </Link>
              )}
              <span
                className={cx(
                  "inline-flex h-6 items-center gap-1 rounded-md border px-2 text-xs",
                  caseData.owner
                    ? "border-slate-700 text-slate-300"
                    : "border-amber-700/60 text-amber-300"
                )}
              >
                <UserRound aria-hidden="true" className="h-3 w-3" />
                {caseData.owner ?? "Unassigned"}
              </span>
              <span className="text-slate-500">
                #{caseData.id} · {caseData.incident_count} incident
                {caseData.incident_count === 1 ? "" : "s"} · opened{" "}
                {formatTimestamp(caseData.created_at)}
                {relativeTime(caseData.created_at) ? ` · ${relativeTime(caseData.created_at)}` : ""}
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
              label="Refresh case"
              onClick={() => void refreshCase()}
              disabled={refreshing}
            />
            <EnterpriseMenu
              label="Export"
              icon={<FileDown aria-hidden="true" className="h-3.5 w-3.5" />}
              items={exportMenuItems}
            />
          </>
        }
        primaryAction={
          canOperate && caseData ? (
            <div className="flex flex-wrap items-center gap-2">
              <EnterpriseMenu
                label="Workflow"
                items={workflowMenuItems}
                disabled={quickActionRunning !== null}
              />
              {primaryStep && (
                <EnterpriseButton
                  tone="primary"
                  size="xs"
                  onClick={primaryStep.onClick}
                  disabled={quickActionRunning !== null}
                  icon={
                    quickActionRunning ? (
                      <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
                    ) : undefined
                  }
                >
                  {primaryStep.label}
                </EnterpriseButton>
              )}
            </div>
          ) : null
        }
      />

      <div className="space-y-3">
        {loading && (
          <EnterprisePanel>
            <EnterpriseSkeleton label="Loading case" rows={6} />
          </EnterprisePanel>
        )}

        {error && (
          <EnterpriseErrorState
            title="Case operation failed"
            message={error}
            onRetry={loadCase}
            className="whitespace-pre-wrap"
          />
        )}

        {caseData && (
          <div className="space-y-6">
            <CaseAiAssessment
              caseAnalysis={caseAnalysis}
              generatingAnalysis={generatingAnalysis}
              canOperate={canOperate}
              onGenerate={() => void handleGenerateAnalysis()}
              onOpenAnalysis={() => selectTab("ai")}
              onAskAssistant={askAssistant}
            />

            <div>
              <EnterpriseTabs
                items={tabs}
                value={tab}
                onChange={selectTab}
                label="Case views"
                idPrefix={CASE_TABS_ID_PREFIX}
              />

              <EnterpriseTabPanel idPrefix={CASE_TABS_ID_PREFIX} id={tab} className="pt-5">
                {tab === "overview" && (
                  <CaseOverviewTab
                    caseData={caseData}
                    incidents={incidents}
                    caseTimeline={caseTimeline}
                    caseClosure={caseClosure}
                    actionCount={caseActions.length}
                    openActionCount={openActionCount}
                    canOperate={canOperate}
                    playbookRecommendations={playbookRecommendations}
                    playbookRecommendationsLoading={loadingPlaybookRecommendations}
                    onSelectTab={selectTab}
                    onEditWorkflow={openWorkflowEditor}
                  />
                )}

                {tab === "ai" && (
                  <CaseAiTab
                    caseData={caseData}
                    caseAnalysis={caseAnalysis}
                    generatingAnalysis={generatingAnalysis}
                    canOperate={canOperate}
                    currentUser={currentUser}
                    onGenerate={() => void handleGenerateAnalysis()}
                  />
                )}

                {tab === "incidents" && (
                  <EnterpriseSection
                    title="Linked incidents"
                    description="The alerts grouped into this case."
                    actions={
                      incidents.length > 15 ? (
                        <EnterpriseButton
                          tone="secondary"
                          size="xs"
                          ariaPressed={relatedIncidentsExpanded}
                          onClick={() => setRelatedIncidentsExpanded((current) => !current)}
                        >
                          {relatedIncidentsExpanded ? "Show latest 15" : `Show all ${incidents.length}`}
                        </EnterpriseButton>
                      ) : null
                    }
                  >
                    {incidents.length === 0 ? (
                      <p className="text-sm text-slate-500">No incidents are linked to this case.</p>
                    ) : (
                      <>
                        {hiddenRelatedIncidents > 0 && (
                          <p className="mb-3 text-sm text-slate-500">
                            Showing the latest {visibleRelatedIncidents.length} of {incidents.length}{" "}
                            incidents.
                          </p>
                        )}
                        <CaseIncidentTable incidents={visibleRelatedIncidents} />
                      </>
                    )}
                  </EnterpriseSection>
                )}

                {tab === "graph" && (
                  <EnterpriseSection
                    title="Investigation graph"
                    description="Read-only relationships between linked incidents, alerts, entities, timeline and AI context."
                  >
                    <InvestigationGraph scope="case" scopeId={caseData.id} />
                  </EnterpriseSection>
                )}

                {tab === "actions" && (
                  <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
                    <EnterpriseSection
                      title="Action plan"
                      description={
                        caseActions.length
                          ? `${openActionCount} open, ${completedActionCount} done, ${caseActions.length} in total. Open and in-progress actions block closure.`
                          : "Analyst tasks to investigate, contain, escalate or close the case."
                      }
                    >
                      {caseActions.length === 0 ? (
                        <p className="text-sm text-slate-500">
                          No actions yet.
                          {canOperate ? " Add one, or ask the AI to suggest a plan." : ""}
                        </p>
                      ) : (
                        <ul className="divide-y divide-slate-800">
                          {caseActions.map((action) => (
                            <CaseActionRow
                              key={action.id}
                              action={action}
                              canOperate={canOperate}
                              updating={updatingActionId === action.id}
                              onStatusChange={(value) =>
                                void handleUpdateActionStatus(action.id, value)
                              }
                              onPriorityChange={(value) =>
                                void handleUpdateActionPriority(action.id, value)
                              }
                            />
                          ))}
                        </ul>
                      )}
                    </EnterpriseSection>

                    <div className="min-w-0 space-y-5">
                      {(canOperate || aiActionSuggestions.length > 0) && (
                        <EnterpriseSection
                          title="Suggested by AI"
                          description="Tasks proposed from the case evidence. Nothing is saved until you create it."
                        >
                          {canOperate && (
                            <EnterpriseButton
                              tone="secondary"
                              size="xs"
                              disabled={generatingSuggestions}
                              onClick={() => void handleGenerateActionSuggestions()}
                              icon={
                                generatingSuggestions ? (
                                  <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
                                ) : (
                                  <Sparkles aria-hidden="true" className="h-3.5 w-3.5" />
                                )
                              }
                            >
                              {generatingSuggestions
                                ? "Generating..."
                                : aiActionSuggestions.length
                                  ? "Suggest again"
                                  : "Suggest actions"}
                            </EnterpriseButton>
                          )}

                          {generatingSuggestions && (
                            <p className="mt-3 text-sm text-slate-400" role="status">
                              The AI is preparing suggestions in the background.
                            </p>
                          )}

                          {suggestionError && (
                            <p className="mt-3 text-sm text-red-300" role="alert">
                              {suggestionError}
                            </p>
                          )}

                          {aiActionSuggestions.length > 0 && (
                            <ul className="mt-4 space-y-3">
                              {aiActionSuggestions.map((suggestion, index) => (
                                <li
                                  key={`${suggestion.title}-${index}`}
                                  className={cx(SOC_CONTROL_CLASSES.panel, "p-3")}
                                >
                                  <div className="text-sm font-medium text-slate-100">
                                    {suggestion.title}
                                  </div>
                                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                                    <EnterpriseBadge
                                      tone={severityTone(suggestion.priority)}
                                      size="compact"
                                      aria-label={`Priority: ${suggestion.priority || "MEDIUM"}`}
                                    >
                                      {formatLabel(suggestion.priority || "MEDIUM")}
                                    </EnterpriseBadge>
                                    <EnterpriseBadge tone="neutral" size="compact">
                                      {formatLabel(suggestion.category || "INVESTIGATION")}
                                    </EnterpriseBadge>
                                  </div>
                                  {suggestion.description && (
                                    <p className="mt-2 text-sm leading-6 text-slate-300">
                                      {suggestion.description}
                                    </p>
                                  )}
                                  {suggestion.suggested_due_at && (
                                    <p className="mt-1 text-xs text-slate-500">
                                      Suggested due {formatTimestamp(suggestion.suggested_due_at)}
                                    </p>
                                  )}
                                  {canOperate && (
                                    <div className="mt-3">
                                      <EnterpriseButton
                                        tone="secondary"
                                        size="xs"
                                        disabled={creatingSuggestionIndex === index}
                                        onClick={() =>
                                          void handleCreateActionFromSuggestion(suggestion, index)
                                        }
                                      >
                                        {creatingSuggestionIndex === index
                                          ? "Creating..."
                                          : "Create action"}
                                      </EnterpriseButton>
                                    </div>
                                  )}
                                </li>
                              ))}
                            </ul>
                          )}
                        </EnterpriseSection>
                      )}

                      {canOperate && (
                        <EnterpriseSection title="Add action">
                          <div className="space-y-3">
                            <CaseField label="Title">
                              <input
                                value={actionForm.title}
                                onChange={(event) =>
                                  setActionForm((current) => ({
                                    ...current,
                                    title: event.target.value,
                                  }))
                                }
                                placeholder="Review correlated incidents"
                                className={CASE_FIELD_CLASS}
                              />
                            </CaseField>
                            <div className="grid gap-3 sm:grid-cols-2">
                              <CaseField label="Category">
                                <select
                                  value={actionForm.category}
                                  onChange={(event) =>
                                    setActionForm((current) => ({
                                      ...current,
                                      category: event.target.value,
                                    }))
                                  }
                                  className={CASE_FIELD_CLASS}
                                >
                                  {ACTION_CATEGORIES.map((value) => (
                                    <option key={value} value={value}>
                                      {formatLabel(value)}
                                    </option>
                                  ))}
                                </select>
                              </CaseField>
                              <CaseField label="Priority">
                                <select
                                  value={actionForm.priority}
                                  onChange={(event) =>
                                    setActionForm((current) => ({
                                      ...current,
                                      priority: event.target.value,
                                    }))
                                  }
                                  className={CASE_FIELD_CLASS}
                                >
                                  {SEVERITY_VALUES.map((value) => (
                                    <option key={value} value={value}>
                                      {formatLabel(value)}
                                    </option>
                                  ))}
                                </select>
                              </CaseField>
                            </div>
                            <CaseField label="Due date">
                              <input
                                type="datetime-local"
                                value={actionForm.due_at}
                                onChange={(event) =>
                                  setActionForm((current) => ({
                                    ...current,
                                    due_at: event.target.value,
                                  }))
                                }
                                className={CASE_FIELD_CLASS}
                              />
                            </CaseField>
                            <CaseField label="Description">
                              <textarea
                                value={actionForm.description}
                                onChange={(event) =>
                                  setActionForm((current) => ({
                                    ...current,
                                    description: event.target.value,
                                  }))
                                }
                                rows={3}
                                placeholder="What the analyst needs to verify or do."
                                className={CASE_FIELD_CLASS}
                              />
                            </CaseField>
                            <div className="flex justify-end">
                              <EnterpriseButton
                                tone="primary"
                                size="xs"
                                disabled={creatingAction}
                                onClick={() => void handleCreateAction()}
                              >
                                {creatingAction ? "Adding..." : "Add action"}
                              </EnterpriseButton>
                            </div>
                          </div>
                        </EnterpriseSection>
                      )}
                    </div>
                  </div>
                )}

                {tab === "response" && (
                  <div className="space-y-5">
                    <EnterpriseSection
                      title="Governed remediation"
                      description="Create, review, approve and convert remediation proposals linked to this case."
                    >
                      <GovernedRemediationPanel
                        scope="case"
                        caseId={caseData.id}
                        currentUser={currentUser}
                        canOperate={canOperate}
                        aiRecommendations={governedRecommendations}
                        onChanged={loadCase}
                      />
                    </EnterpriseSection>

                    {canOperate && (
                      <EnterpriseSection
                        title="Recommended playbooks"
                        description="Read-only guidance from the knowledge base for this case."
                      >
                        <RecommendedPlaybooksPanel
                          response={playbookRecommendations}
                          loading={loadingPlaybookRecommendations}
                          error={playbookRecommendationsError}
                          generationStatus={playbookGenerationStatus}
                          onGenerate={() => void generatePlaybookRecommendations()}
                        />
                      </EnterpriseSection>
                    )}
                  </div>
                )}

                {tab === "closure" && (
                  <div className="space-y-5">
                    <CaseClosureReadiness
                      caseClosure={caseClosure}
                      onOpenActions={() => selectTab("actions")}
                    />

                    <EnterpriseSection
                      title="Closure checklist"
                      description="The evidence needed before the case can be closed or marked as a false positive."
                    >
                      {canOperate ? (
                        <div className="space-y-4">
                          <div className="grid gap-3 md:grid-cols-2">
                            <CaseField label="Closure decision">
                              <select
                                value={closureForm.closure_decision}
                                onChange={(event) =>
                                  setClosureForm((current) => ({
                                    ...current,
                                    closure_decision: event.target.value,
                                  }))
                                }
                                className={CASE_FIELD_CLASS}
                              >
                                {CLOSURE_DECISIONS.map((value) => (
                                  <option key={value} value={value}>
                                    {formatLabel(value)}
                                  </option>
                                ))}
                              </select>
                            </CaseField>
                            <CaseField label="Final severity">
                              <select
                                value={closureForm.final_severity}
                                onChange={(event) =>
                                  setClosureForm((current) => ({
                                    ...current,
                                    final_severity: event.target.value,
                                  }))
                                }
                                className={CASE_FIELD_CLASS}
                              >
                                {SEVERITY_VALUES.map((value) => (
                                  <option key={value} value={value}>
                                    {formatLabel(value)}
                                  </option>
                                ))}
                              </select>
                            </CaseField>
                            <CaseField label="Root cause or conclusion">
                              <textarea
                                value={closureForm.root_cause}
                                onChange={(event) =>
                                  setClosureForm((current) => ({
                                    ...current,
                                    root_cause: event.target.value,
                                  }))
                                }
                                rows={4}
                                placeholder="What caused the case, or what conclusion was reached?"
                                className={CASE_FIELD_CLASS}
                              />
                            </CaseField>
                            <CaseField label="Evidence reviewed">
                              <textarea
                                value={closureForm.evidence_reviewed}
                                onChange={(event) =>
                                  setClosureForm((current) => ({
                                    ...current,
                                    evidence_reviewed: event.target.value,
                                  }))
                                }
                                rows={4}
                                placeholder="Which alerts, logs, correlations or AI analysis were reviewed?"
                                className={CASE_FIELD_CLASS}
                              />
                            </CaseField>
                            <CaseField label="Actions summary">
                              <textarea
                                value={closureForm.actions_summary}
                                onChange={(event) =>
                                  setClosureForm((current) => ({
                                    ...current,
                                    actions_summary: event.target.value,
                                  }))
                                }
                                rows={4}
                                placeholder="Completed, cancelled or waived actions."
                                className={CASE_FIELD_CLASS}
                              />
                            </CaseField>
                            <CaseField label="Residual risk">
                              <textarea
                                value={closureForm.residual_risk}
                                onChange={(event) =>
                                  setClosureForm((current) => ({
                                    ...current,
                                    residual_risk: event.target.value,
                                  }))
                                }
                                rows={4}
                                placeholder="What risk remains after closure?"
                                className={CASE_FIELD_CLASS}
                              />
                            </CaseField>
                          </div>

                          <CaseField label="Closure reason">
                            <textarea
                              value={closureForm.closure_reason}
                              onChange={(event) =>
                                setClosureForm((current) => ({
                                  ...current,
                                  closure_reason: event.target.value,
                                }))
                              }
                              rows={3}
                              placeholder="Why is this case ready to be closed?"
                              className={CASE_FIELD_CLASS}
                            />
                          </CaseField>

                          <div className={cx(SOC_CONTROL_CLASSES.panel, "p-4")}>
                            <div className="grid gap-4 md:grid-cols-[minmax(0,1fr)_minmax(14rem,18rem)] md:items-end">
                              <label className="flex items-start gap-3">
                                <input
                                  type="checkbox"
                                  checked={closureForm.closure_approved}
                                  onChange={(event) =>
                                    setClosureForm((current) => ({
                                      ...current,
                                      closure_approved: event.target.checked,
                                      closure_approved_by: event.target.checked
                                        ? current.closure_approved_by || currentUsername
                                        : "",
                                    }))
                                  }
                                  className="mt-1 h-4 w-4 accent-cyan-500"
                                />
                                <span>
                                  <span className="block text-sm font-medium text-slate-100">
                                    I approve this case for closure
                                  </span>
                                  <span className="mt-0.5 block text-sm leading-5 text-slate-400">
                                    Only after the evidence, actions, residual risk and decision
                                    have been reviewed.
                                  </span>
                                </span>
                              </label>
                              <CaseField label="Approved by">
                                <input
                                  value={closureForm.closure_approved_by}
                                  onChange={(event) =>
                                    setClosureForm((current) => ({
                                      ...current,
                                      closure_approved_by: event.target.value,
                                    }))
                                  }
                                  placeholder={currentUsername}
                                  disabled={!closureForm.closure_approved}
                                  className={CASE_FIELD_CLASS}
                                />
                              </CaseField>
                            </div>
                            {caseClosure?.checklist?.closure_approved_by && (
                              <p className="mt-3 text-xs text-slate-500">
                                Last approved by {caseClosure.checklist.closure_approved_by} ·{" "}
                                {formatTimestamp(caseClosure.checklist.closure_approved_at)}
                              </p>
                            )}
                          </div>

                          <div className="flex flex-wrap items-center justify-between gap-3">
                            <p className="text-xs text-slate-500">
                              {caseClosure?.checklist?.reviewed_by
                                ? `Last saved by ${caseClosure.checklist.reviewed_by}${
                                    caseClosure.checklist.reviewed_at
                                      ? ` · ${formatTimestamp(caseClosure.checklist.reviewed_at)}`
                                      : ""
                                  }`
                                : "Not saved yet."}
                            </p>
                            <EnterpriseButton
                              tone="primary"
                              size="xs"
                              disabled={savingClosureChecklist}
                              onClick={() => void handleSaveClosureChecklist()}
                            >
                              {savingClosureChecklist ? "Saving..." : "Save closure checklist"}
                            </EnterpriseButton>
                          </div>
                        </div>
                      ) : (
                        <CaseClosureSummary checklist={caseClosure?.checklist ?? null} />
                      )}
                    </EnterpriseSection>

                    {canOperate && (
                      <EnterpriseDisclosure
                        title="Similar closures and context"
                        description="Advisory results from semantic memory. They support the review but do not decide it."
                      >
                        <CaseClosureSemanticContextPanel
                          context={closureSemanticContext}
                          loading={loadingClosureSemanticContext}
                          error={closureSemanticContextError}
                          onRefresh={() => void refreshClosureSemanticContext()}
                        />
                      </EnterpriseDisclosure>
                    )}
                  </div>
                )}

                {tab === "activity" && (
                  <div className="space-y-5">
                    <EnterpriseSection
                      title="Timeline"
                      description="Incidents, AI analysis, actions, workflow and closure events in time order."
                      actions={
                        caseTimeline.length > 12 ? (
                          <EnterpriseButton
                            tone="secondary"
                            size="xs"
                            ariaPressed={timelineExpanded}
                            onClick={() => setTimelineExpanded((current) => !current)}
                          >
                            {timelineExpanded ? "Show latest 12" : `Show all ${caseTimeline.length}`}
                          </EnterpriseButton>
                        ) : null
                      }
                    >
                      {caseTimeline.length === 0 ? (
                        <p className="text-sm text-slate-500">No timeline events yet.</p>
                      ) : (
                        <>
                          {hiddenTimelineEvents > 0 && (
                            <p className="mb-4 text-sm text-slate-500">
                              {hiddenTimelineEvents} older event
                              {hiddenTimelineEvents === 1 ? " is" : "s are"} hidden.
                            </p>
                          )}
                          <CaseTimelineList items={visibleTimeline} />
                        </>
                      )}
                    </EnterpriseSection>

                    <EnterpriseSection
                      title="Audit log"
                      description="Who changed the workflow, the actions and the closure checklist. Newest first."
                      actions={
                        auditTrail.length > 10 ? (
                          <EnterpriseButton
                            tone="secondary"
                            size="xs"
                            ariaPressed={auditTrailExpanded}
                            onClick={() => setAuditTrailExpanded((current) => !current)}
                          >
                            {auditTrailExpanded ? "Show latest 10" : `Show all ${auditTrail.length}`}
                          </EnterpriseButton>
                        ) : null
                      }
                    >
                      {auditTrail.length === 0 ? (
                        <p className="text-sm text-slate-500">No audit events yet.</p>
                      ) : (
                        <>
                          {hiddenAuditEvents > 0 && (
                            <p className="mb-4 text-sm text-slate-500">
                              {hiddenAuditEvents} older event
                              {hiddenAuditEvents === 1 ? " is" : "s are"} hidden.
                            </p>
                          )}
                          <CaseAuditList events={[...visibleAuditTrail].reverse()} />
                        </>
                      )}
                    </EnterpriseSection>
                  </div>
                )}
              </EnterpriseTabPanel>
            </div>
          </div>
        )}
      </div>

      {canOperate && caseData && (
        <EnterpriseModal
          open={workflowEditorOpen}
          title="Edit case workflow"
          description="Ownership, status, severity review and SLA. Every change is recorded in the audit log."
          onClose={closeWorkflowEditor}
          closeDisabled={savingWorkflow}
          className="w-[min(40rem,calc(100vw-2rem))]"
          actions={
            <>
              <EnterpriseButton
                tone="secondary"
                size="xs"
                disabled={savingWorkflow}
                onClick={closeWorkflowEditor}
              >
                Cancel
              </EnterpriseButton>
              <EnterpriseButton
                tone="primary"
                size="xs"
                disabled={savingWorkflow}
                onClick={() => void saveWorkflowFromEditor()}
              >
                {savingWorkflow ? "Saving..." : "Save workflow"}
              </EnterpriseButton>
            </>
          }
        >
          <div className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <CaseField label="Owner">
                <input
                  value={workflowForm.owner}
                  onChange={(event) =>
                    setWorkflowForm((current) => ({ ...current, owner: event.target.value }))
                  }
                  placeholder="Unassigned"
                  className={CASE_FIELD_CLASS}
                />
              </CaseField>
              <CaseField label="Assignee">
                <input
                  value={workflowForm.assignee}
                  onChange={(event) =>
                    setWorkflowForm((current) => ({ ...current, assignee: event.target.value }))
                  }
                  placeholder="Unassigned"
                  className={CASE_FIELD_CLASS}
                />
              </CaseField>
              <CaseField label="Status">
                <select
                  value={workflowForm.status}
                  onChange={(event) =>
                    setWorkflowForm((current) => ({ ...current, status: event.target.value }))
                  }
                  className={CASE_FIELD_CLASS}
                >
                  {CASE_STATUS_VALUES.map((value) => (
                    <option key={value} value={value}>
                      {formatLabel(value)}
                    </option>
                  ))}
                </select>
              </CaseField>
              <CaseField label="Severity review">
                <select
                  value={workflowForm.severity}
                  onChange={(event) =>
                    setWorkflowForm((current) => ({ ...current, severity: event.target.value }))
                  }
                  className={CASE_FIELD_CLASS}
                >
                  {SEVERITY_VALUES.map((value) => (
                    <option key={value} value={value}>
                      {formatLabel(value)}
                    </option>
                  ))}
                </select>
              </CaseField>
              <CaseField label="SLA due date" className="sm:col-span-2">
                <input
                  type="datetime-local"
                  value={workflowForm.sla_due_at}
                  onChange={(event) =>
                    setWorkflowForm((current) => ({ ...current, sla_due_at: event.target.value }))
                  }
                  className={CASE_FIELD_CLASS}
                />
              </CaseField>
            </div>
            <CaseField label="Status reason">
              <textarea
                value={workflowForm.status_reason}
                onChange={(event) =>
                  setWorkflowForm((current) => ({
                    ...current,
                    status_reason: event.target.value,
                  }))
                }
                rows={3}
                placeholder="Why is the case in this state?"
                className={CASE_FIELD_CLASS}
              />
            </CaseField>
            <p className="text-xs text-slate-500">
              Last reviewed by {caseData.last_reviewed_by ?? "nobody yet"}
              {caseData.last_reviewed_at ? ` · ${formatTimestamp(caseData.last_reviewed_at)}` : ""}
            </p>
            {error && (
              <p className="whitespace-pre-wrap text-sm text-red-300" role="alert">
                {error}
              </p>
            )}
          </div>
        </EnterpriseModal>
      )}
    </AppShell>
  );
}
