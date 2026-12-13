"use client";

import { useCallback, useEffect, useState, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import { Check, ChevronDown, ChevronRight, ChevronUp, Compass, Minus } from "lucide-react";
import { EnterpriseBadge, EnterpriseButton } from "@/components/enterprise";
import { formatDateTime, relativeTime } from "@/lib/format";
import {
  STATUS_STAGE,
  WORKFLOW_STAGES,
  closedAsHarmless,
  closingOutcome,
  normalizeStatus,
  reachedStatuses,
  stageStates,
  transitionsFor,
  type IncidentTransition,
  type StageState,
  type StatusAuditEvent,
  type WorkflowStageId,
} from "@/lib/incident-workflow";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

export type GuideTab = "overview" | "ai" | "evidence" | "graph" | "response" | "activity";

export type IncidentGuideContext = {
  /** The AI assessment's call, e.g. "Standard triage review". */
  assessmentDecision: string;
  relatedCount: number;
  correlationWindowMinutes?: number | null;
  networkCount: number;
  dnsCount: number;
  notesCount: number;
  recommendedCheck: string | null;
  topPlaybook: string | null;
};

type StepAction =
  | { kind: "tab"; tab: GuideTab }
  | { kind: "assessment" }
  | { kind: "assistant" }
  | { kind: "note" }
  | { kind: "case" }
  | { kind: "href"; href: string };

type GuideStep = {
  key: string;
  label: string;
  detail: string;
  action: StepAction;
  /** Known from the incident's data; otherwise the step counts as done once opened. */
  done?: boolean;
};

type IncidentWorkflowGuideProps = {
  incidentId: number | string;
  status: string | null | undefined;
  auditEvents: readonly StatusAuditEvent[];
  host: string | null;
  canOperate: boolean;
  isAdmin: boolean;
  context: IncidentGuideContext;
  exceptionHref: string | null;
  creatingCase: boolean;
  onOpenTab: (tab: GuideTab) => void;
  onShowAssessment: () => void;
  onAskAssistant: () => void;
  onWriteNote: () => void;
  onCreateCase: () => void;
  onTransition: (transition: IncidentTransition) => void;
};

const COLLAPSED_KEY = "soc.incident-guide.collapsed";
const viewedKey = (incidentId: number | string) => `soc.incident-guide.viewed.${incidentId}`;

function plural(count: number, one: string, many: string) {
  return `${count} ${count === 1 ? one : many}`;
}

function stepsFor(
  stage: WorkflowStageId,
  context: IncidentGuideContext,
  host: string | null,
  canOperate: boolean,
): GuideStep[] {
  const notesStep = (label: string): GuideStep => ({
    key: "notes",
    label,
    detail: context.notesCount
      ? `${plural(context.notesCount, "note", "notes")} so far`
      : "No notes yet",
    action: { kind: "note" },
    done: context.notesCount > 0,
  });

  switch (stage) {
    case "triage":
      return [
        {
          key: "assessment",
          label: "Read the AI assessment",
          detail: `It suggests: ${context.assessmentDecision}. Advisory: check it against the evidence.`,
          action: { kind: "assessment" },
        },
        {
          key: "what-happened",
          label: "See what happened and why it became an incident",
          detail: "Key events, rule, host and user",
          action: { kind: "tab", tab: "overview" },
        },
        {
          key: "related",
          label: "Look for related activity on the host",
          detail: context.relatedCount
            ? `${plural(context.relatedCount, "related incident", "related incidents")}${
                context.correlationWindowMinutes
                  ? ` within ${context.correlationWindowMinutes} min`
                  : ""
              }`
            : "Single signal: nothing else was correlated",
          action: { kind: "tab", tab: "evidence" },
        },
        ...(context.recommendedCheck
          ? [
              {
                key: "checks",
                label: "Do the checks the AI recommends",
                detail: context.recommendedCheck,
                action: { kind: "tab", tab: "ai" } as StepAction,
              },
            ]
          : []),
      ];
    case "investigate":
      return [
        {
          key: "timeline",
          label: "Rebuild the timeline",
          detail: "Alert, telemetry and analyst activity in time order",
          action: { kind: "tab", tab: "evidence" },
        },
        {
          key: "network",
          label: "Check network and DNS activity",
          detail:
            context.networkCount || context.dnsCount
              ? `${plural(context.networkCount, "network record", "network records")}, ${plural(
                  context.dnsCount,
                  "DNS query",
                  "DNS queries"
                )}`
              : "No network or DNS records are linked",
          action: { kind: "tab", tab: "evidence" },
        },
        {
          key: "graph",
          label: "Explore related hosts, users and alerts",
          detail: "Investigation graph",
          action: { kind: "tab", tab: "graph" },
        },
        {
          key: "assistant",
          label: "Ask the assistant",
          detail: "Questions about this incident and its evidence",
          action: { kind: "assistant" },
        },
        notesStep("Write down what you found"),
        ...(canOperate
          ? [
              {
                key: "case",
                label: "More than one incident involved? Group them in a case",
                detail: "A case collects incidents, tasks and the closure review",
                action: { kind: "case" } as StepAction,
              },
            ]
          : []),
      ];
    case "respond":
      return [
        {
          key: "plan",
          label: "Review the response plan",
          detail: "Containment, validation steps and rollback; ask the AI for a fuller analysis",
          action: { kind: "tab", tab: "response" },
        },
        {
          key: "playbook",
          label: "Follow the playbook",
          detail: context.topPlaybook ?? "No playbook matched yet",
          action: { kind: "tab", tab: "response" },
        },
        {
          key: "actions",
          label: "Run or record the remediation actions",
          detail: "Governed actions need an approval before they run",
          action: { kind: "tab", tab: "response" },
        },
        notesStep("Write down the actions taken"),
      ];
    case "close":
      return [
        {
          key: "stopped",
          label: "Check that the activity has stopped",
          detail: host ? `Newer incidents on ${host}` : "Newer incidents on the host",
          action: {
            kind: "href",
            href: host ? `/incidents?host=${encodeURIComponent(host)}` : "/incidents",
          },
        },
        {
          key: "review",
          label: "Review the notes and the lifecycle",
          detail: context.notesCount
            ? `${plural(context.notesCount, "note", "notes")} to summarise`
            : "No notes: the closing summary is all that will remain",
          action: { kind: "tab", tab: "activity" },
        },
      ];
  }
}

function StageMarker({ state, index }: { state: StageState; index: number }) {
  return (
    <span
      aria-hidden="true"
      className={cx(
        "flex h-6 w-6 shrink-0 items-center justify-center rounded-full border text-xs font-semibold",
        state === "done" && "border-emerald-500/60 bg-emerald-500/15 text-emerald-300",
        state === "current" && "border-cyan-400 bg-cyan-500 text-slate-950",
        state === "skipped" && "border-slate-700 bg-slate-900 text-slate-500",
        state === "upcoming" && "border-slate-700 bg-slate-950 text-slate-500"
      )}
    >
      {state === "done" ? (
        <Check className="h-3.5 w-3.5" />
      ) : state === "skipped" ? (
        <Minus className="h-3.5 w-3.5" />
      ) : (
        index + 1
      )}
    </span>
  );
}

const STATE_TEXT: Record<StageState, string> = {
  done: "Done",
  current: "Now",
  skipped: "Skipped",
  upcoming: "",
};

function StageStepper({ states }: { states: Record<WorkflowStageId, StageState> }) {
  return (
    <ol className="flex flex-wrap items-center gap-x-2 gap-y-2" aria-label="Incident handling stages">
      {WORKFLOW_STAGES.map((stage, index) => {
        const state = states[stage.id];
        return (
          <li
            key={stage.id}
            className="flex items-center gap-2"
            aria-current={state === "current" ? "step" : undefined}
          >
            {index > 0 && (
              <span
                aria-hidden="true"
                className={cx(
                  "hidden h-px w-6 sm:block md:w-10",
                  state === "upcoming" ? "bg-slate-800" : "bg-slate-600"
                )}
              />
            )}
            <StageMarker state={state} index={index} />
            <span
              className={cx(
                "text-sm",
                state === "current" ? "font-semibold text-slate-100" : "text-slate-400"
              )}
            >
              {stage.label}
            </span>
            {STATE_TEXT[state] && (
              <span
                className={cx(
                  "text-xs",
                  state === "current" ? "text-cyan-300" : "text-slate-500"
                )}
              >
                {state === "current" ? "· now" : `· ${STATE_TEXT[state].toLowerCase()}`}
              </span>
            )}
          </li>
        );
      })}
    </ol>
  );
}

function StepRow({
  step,
  index,
  viewed,
  onOpen,
}: {
  step: GuideStep;
  index: number;
  viewed: boolean;
  onOpen: () => void;
}) {
  const done = step.done ?? viewed;
  return (
    <li>
      <button
        type="button"
        onClick={onOpen}
        className={cx(
          "group flex w-full items-start gap-3 rounded-lg px-2 py-2 text-left hover:bg-slate-800/50",
          SOC_CONTROL_CLASSES.focus
        )}
      >
        <span
          aria-hidden="true"
          className={cx(
            "mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border text-[11px] font-semibold",
            done
              ? "border-emerald-500/60 bg-emerald-500/15 text-emerald-300"
              : "border-slate-600 text-slate-400"
          )}
        >
          {done ? <Check className="h-3 w-3" /> : index + 1}
        </span>
        <span className="min-w-0 flex-1">
          <span className="block text-sm font-medium text-slate-100 group-hover:text-cyan-200">
            {step.label}
            {done && (
              <span className="sr-only">{step.done ? " (done)" : " (opened)"}</span>
            )}
          </span>
          <span className="line-clamp-2 block text-xs leading-5 text-slate-400">{step.detail}</span>
        </span>
        <ChevronRight
          aria-hidden="true"
          className="mt-1 h-4 w-4 shrink-0 text-slate-600 group-hover:text-cyan-300"
        />
      </button>
    </li>
  );
}

function DecisionList({
  transitions,
  onTransition,
  extra,
}: {
  transitions: IncidentTransition[];
  onTransition: (transition: IncidentTransition) => void;
  extra?: ReactNode;
}) {
  return (
    <ul className="space-y-2.5">
      {transitions.map((transition) => (
        <li key={transition.id}>
          <EnterpriseButton
            tone={transition.emphasis === "primary" ? "primary" : "secondary"}
            size="xs"
            className="w-full justify-center"
            onClick={() => onTransition(transition)}
          >
            {transition.label}
          </EnterpriseButton>
          <p className="mt-1 text-xs leading-5 text-slate-500">{transition.hint}</p>
        </li>
      ))}
      {extra}
    </ul>
  );
}

export default function IncidentWorkflowGuide({
  incidentId,
  status,
  auditEvents,
  host,
  canOperate,
  isAdmin,
  context,
  exceptionHref,
  creatingCase,
  onOpenTab,
  onShowAssessment,
  onAskAssistant,
  onWriteNote,
  onCreateCase,
  onTransition,
}: IncidentWorkflowGuideProps) {
  const router = useRouter();
  const [collapsed, setCollapsed] = useState(false);
  const [viewed, setViewed] = useState<ReadonlySet<string>>(new Set());

  // Browser storage is read after mounting, so the server render and the first
  // client render agree.
  useEffect(() => {
    const timer = window.setTimeout(() => {
      try {
        setCollapsed(window.localStorage.getItem(COLLAPSED_KEY) === "1");
        const stored = JSON.parse(window.localStorage.getItem(viewedKey(incidentId)) ?? "[]");
        if (Array.isArray(stored)) setViewed(new Set(stored.map(String)));
      } catch {
        // Storage can be unavailable or hold an old value: start empty.
      }
    }, 0);
    return () => window.clearTimeout(timer);
  }, [incidentId]);

  const toggleCollapsed = useCallback(() => {
    setCollapsed((value) => {
      try {
        window.localStorage.setItem(COLLAPSED_KEY, value ? "0" : "1");
      } catch {
        // Not remembered: the guide still toggles.
      }
      return !value;
    });
  }, []);

  const markViewed = useCallback(
    (key: string) => {
      setViewed((current) => {
        if (current.has(key)) return current;
        const next = new Set(current).add(key);
        try {
          window.localStorage.setItem(viewedKey(incidentId), JSON.stringify([...next]));
        } catch {
          // Not remembered: the mark stays for this visit.
        }
        return next;
      });
    },
    [incidentId]
  );

  const current = normalizeStatus(status);
  const stage = STATUS_STAGE[current];
  const states = stageStates(current, reachedStatuses(auditEvents));
  const stageInfo = WORKFLOW_STAGES.find((item) => item.id === stage);
  const outcome = closingOutcome(current, auditEvents);
  const steps = stage === "done" ? [] : stepsFor(stage, context, host, canOperate);
  const transitions = transitionsFor(current);
  const stageNumber = stageInfo ? WORKFLOW_STAGES.indexOf(stageInfo) + 1 : null;

  function openStep(step: GuideStep) {
    markViewed(step.key);
    const action = step.action;
    if (action.kind === "tab") onOpenTab(action.tab);
    else if (action.kind === "assessment") onShowAssessment();
    else if (action.kind === "assistant") onAskAssistant();
    else if (action.kind === "note") onWriteNote();
    else if (action.kind === "case") {
      if (!creatingCase) onCreateCase();
    } else router.push(action.href);
  }

  const showException = isAdmin && exceptionHref && closedAsHarmless(outcome, current);

  return (
    <section
      aria-labelledby="incident-guide-heading"
      className="rounded-xl border border-slate-800 bg-slate-900/60"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 pt-4">
        <div className="flex items-center gap-2">
          <Compass aria-hidden="true" className="h-4 w-4 text-cyan-400" />
          <h2 id="incident-guide-heading" className="text-base font-semibold text-slate-100">
            Investigation guide
          </h2>
        </div>
        <EnterpriseButton
          tone="ghost"
          size="xs"
          onClick={toggleCollapsed}
          aria-expanded={!collapsed}
          aria-controls="incident-guide-body"
          icon={
            collapsed ? (
              <ChevronDown aria-hidden="true" className="h-3.5 w-3.5" />
            ) : (
              <ChevronUp aria-hidden="true" className="h-3.5 w-3.5" />
            )
          }
        >
          {collapsed ? "Show steps" : "Hide steps"}
        </EnterpriseButton>
      </div>

      <div className="px-5 pb-4 pt-3">
        <StageStepper states={states} />
      </div>

      {!collapsed && (
        <div id="incident-guide-body" className="border-t border-slate-800 px-5 py-4">
          {stage === "done" ? (
            <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_17rem]">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-slate-100">Outcome</span>
                  <EnterpriseBadge tone={current === "FALSE_POSITIVE" ? "neutral" : "success"} size="compact">
                    {outcome?.verdict ?? "Closed"}
                  </EnterpriseBadge>
                </div>
                {outcome?.comment ? (
                  <p className="mt-2 whitespace-pre-wrap text-sm leading-6 text-slate-200">
                    {outcome.comment}
                  </p>
                ) : (
                  <p className="mt-2 text-sm text-slate-500">
                    No closing summary was recorded with the status change.
                  </p>
                )}
                {(outcome?.by || outcome?.at) && (
                  <p className="mt-2 text-xs text-slate-500">
                    {outcome.by ? `By ${outcome.by}` : ""}
                    {outcome.by && outcome.at ? " · " : ""}
                    {outcome.at
                      ? `${formatDateTime(outcome.at)}${
                          relativeTime(outcome.at) ? ` (${relativeTime(outcome.at)})` : ""
                        }`
                      : ""}
                  </p>
                )}
              </div>
              {canOperate && (
                <DecisionList
                  transitions={transitions}
                  onTransition={onTransition}
                  extra={
                    showException ? (
                      <li>
                        <EnterpriseButton
                          tone="secondary"
                          size="xs"
                          className="w-full justify-center"
                          href={exceptionHref}
                        >
                          Stop similar incidents
                        </EnterpriseButton>
                        <p className="mt-1 text-xs leading-5 text-slate-500">
                          Draft a detection exception, so that this alert pattern no longer opens
                          incidents.
                        </p>
                      </li>
                    ) : null
                  }
                />
              )}
            </div>
          ) : (
            <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_17rem]">
              <div className="min-w-0">
                <p className="text-xs font-medium uppercase tracking-wide text-cyan-300">
                  Step {stageNumber} · {stageInfo?.label}
                </p>
                <p className="mt-1 text-sm font-semibold text-slate-100">{stageInfo?.question}</p>
                <ol className="mt-2 space-y-0.5">
                  {steps.map((step, index) => (
                    <StepRow
                      key={step.key}
                      step={step}
                      index={index}
                      viewed={viewed.has(step.key)}
                      onOpen={() => openStep(step)}
                    />
                  ))}
                </ol>
              </div>
              <div className="min-w-0 lg:border-l lg:border-slate-800 lg:pl-5">
                <p className="mb-2.5 text-sm font-semibold text-slate-100">When you have decided</p>
                {canOperate ? (
                  <DecisionList transitions={transitions} onTransition={onTransition} />
                ) : (
                  <p className="text-sm leading-6 text-slate-500">
                    Your role is read-only: an analyst or an administrator changes the status.
                  </p>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
