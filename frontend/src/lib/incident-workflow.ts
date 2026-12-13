/**
 * Incident handling workflow: the stages an analyst goes through, the status
 * each decision sets and what must be written down when it is made.
 *
 * The backend stores only the status and, for every change, a comment in the
 * incident's lifecycle audit. Everything here is derived from those two.
 */

export type IncidentStatus =
  | "NEW"
  | "TRIAGED"
  | "INVESTIGATING"
  | "ESCALATED"
  | "CONTAINED"
  | "RESOLVED"
  | "CLOSED"
  | "FALSE_POSITIVE";

export const INCIDENT_STATUSES: readonly IncidentStatus[] = [
  "NEW",
  "TRIAGED",
  "INVESTIGATING",
  "ESCALATED",
  "CONTAINED",
  "RESOLVED",
  "CLOSED",
  "FALSE_POSITIVE",
];

export const STATUS_INFO: Record<IncidentStatus, { label: string; meaning: string }> = {
  NEW: { label: "New", meaning: "Nobody has triaged it yet." },
  TRIAGED: {
    label: "Triaged",
    meaning: "Triage is done and the incident needs an investigation that has not started yet.",
  },
  INVESTIGATING: { label: "Investigating", meaning: "An analyst is investigating it." },
  ESCALATED: {
    label: "Escalated",
    meaning: "Handed over to a senior analyst or to incident response.",
  },
  CONTAINED: {
    label: "Contained",
    meaning: "The activity is stopped, but its cause has not been removed yet.",
  },
  RESOLVED: {
    label: "Resolved",
    meaning: "The cause is removed and the incident is waiting for the closing review.",
  },
  CLOSED: { label: "Closed", meaning: "Handled and documented." },
  FALSE_POSITIVE: {
    label: "False positive",
    meaning: "The detection was wrong: there was no threat.",
  },
};

export function isIncidentStatus(value: string | null | undefined): value is IncidentStatus {
  return (INCIDENT_STATUSES as readonly string[]).includes((value ?? "").toUpperCase());
}

export function normalizeStatus(value: string | null | undefined): IncidentStatus {
  const upper = (value ?? "").toUpperCase();
  return isIncidentStatus(upper) ? upper : "NEW";
}

export type WorkflowStageId = "triage" | "investigate" | "respond" | "close";

export type WorkflowStage = {
  id: WorkflowStageId;
  label: string;
  question: string;
};

export const WORKFLOW_STAGES: readonly WorkflowStage[] = [
  { id: "triage", label: "Triage", question: "Is this a real threat?" },
  {
    id: "investigate",
    label: "Investigate",
    question: "What happened, how far did it go and is it still going on?",
  },
  { id: "respond", label: "Respond", question: "Remove the cause and return to normal." },
  { id: "close", label: "Close", question: "Record the outcome for whoever reads it next." },
];

/** "done" means the incident is closed: no stage is left. */
export const STATUS_STAGE: Record<IncidentStatus, WorkflowStageId | "done"> = {
  NEW: "triage",
  TRIAGED: "investigate",
  INVESTIGATING: "investigate",
  ESCALATED: "investigate",
  CONTAINED: "respond",
  RESOLVED: "close",
  CLOSED: "done",
  FALSE_POSITIVE: "done",
};

export function isClosedStatus(status: IncidentStatus): boolean {
  return STATUS_STAGE[status] === "done";
}

export type StageState = "done" | "current" | "skipped" | "upcoming";

/**
 * State of every stage for the current status. `reached` lists the statuses
 * the incident has had, from its lifecycle audit: a stage before the current
 * one that the incident never went through is shown as skipped.
 */
export function stageStates(
  status: IncidentStatus,
  reached: readonly string[],
): Record<WorkflowStageId, StageState> {
  const current = STATUS_STAGE[status];
  const currentIndex =
    current === "done"
      ? WORKFLOW_STAGES.length
      : WORKFLOW_STAGES.findIndex((stage) => stage.id === current);
  const reachedStages = new Set(
    reached.filter(isIncidentStatus).map((value) => STATUS_STAGE[normalizeStatus(value)]),
  );

  const result = {} as Record<WorkflowStageId, StageState>;
  WORKFLOW_STAGES.forEach((stage, index) => {
    if (index === currentIndex) {
      result[stage.id] = "current";
    } else if (index > currentIndex) {
      result[stage.id] = "upcoming";
    } else if (stage.id === "triage" || reachedStages.has(stage.id)) {
      // Leaving NEW is the triage decision, whatever status it led to.
      result[stage.id] = "done";
    } else {
      result[stage.id] = "skipped";
    }
  });
  if (current === "done") result.close = "done";
  return result;
}

export type TransitionVerdict = {
  id: string;
  status: IncidentStatus;
  label: string;
  hint: string;
  /** Written before the analyst's comment, to keep verdicts that share a status apart. */
  commentPrefix?: string;
  placeholder: string;
};

export type IncidentTransition = {
  id: string;
  label: string;
  /** One line under the button: what choosing it means. */
  hint: string;
  title: string;
  description: string;
  commentLabel: string;
  commentRequired: boolean;
  /** One verdict: the button sets that status. Several: the analyst picks one in the dialog. */
  verdicts: readonly TransitionVerdict[];
  emphasis: "primary" | "secondary";
};

export const EXPECTED_ACTIVITY_PREFIX = "Expected activity";

const NOT_A_THREAT: IncidentTransition = {
  id: "not-a-threat",
  label: "Not a threat",
  hint: "False positive or expected activity: closes the incident.",
  title: "Close as not a threat",
  description: "Choose why there is no threat and explain it: the next analyst relies on it.",
  commentLabel: "Reason",
  commentRequired: true,
  emphasis: "secondary",
  verdicts: [
    {
      id: "false-positive",
      status: "FALSE_POSITIVE",
      label: "False positive",
      hint: "The detection is wrong: what it describes did not happen.",
      placeholder: "Why the detection is wrong, e.g. the rule matched a harmless string in a log line.",
    },
    {
      id: "expected-activity",
      status: "CLOSED",
      label: "Expected activity",
      hint: "It happened, but it is authorised or harmless.",
      commentPrefix: EXPECTED_ACTIVITY_PREFIX,
      placeholder: "Who or what did it and why it is fine, e.g. the scheduled backup run by IT.",
    },
  ],
};

const START_INVESTIGATION: IncidentTransition = {
  id: "investigate",
  label: "Investigate",
  hint: "Real or unclear: look at the evidence before deciding.",
  title: "Start the investigation",
  description: "The incident moves to Investigating. Add what you noticed during triage, if anything.",
  commentLabel: "Triage notes",
  commentRequired: false,
  emphasis: "primary",
  verdicts: [
    {
      id: "investigating",
      status: "INVESTIGATING",
      label: "Investigating",
      hint: STATUS_INFO.INVESTIGATING.meaning,
      placeholder: "Optional: what made you decide to investigate.",
    },
  ],
};

const TRIAGED_LATER: IncidentTransition = {
  id: "triaged",
  label: "Triaged, investigate later",
  hint: "Needs an investigation that someone will start later.",
  title: "Mark as triaged",
  description: "The incident stays open in the Triaged state until someone starts the investigation.",
  commentLabel: "Triage notes",
  commentRequired: false,
  emphasis: "secondary",
  verdicts: [
    {
      id: "triaged",
      status: "TRIAGED",
      label: "Triaged",
      hint: STATUS_INFO.TRIAGED.meaning,
      placeholder: "Optional: what the investigation should look at first.",
    },
  ],
};

const CONTAINED: IncidentTransition = {
  id: "contained",
  label: "Threat contained",
  hint: "The activity is stopped; its cause still has to be removed.",
  title: "Mark the threat as contained",
  description: "Describe how the activity was stopped, so that it can be undone or checked later.",
  commentLabel: "How it was contained",
  commentRequired: true,
  emphasis: "primary",
  verdicts: [
    {
      id: "contained",
      status: "CONTAINED",
      label: "Contained",
      hint: STATUS_INFO.CONTAINED.meaning,
      placeholder: "e.g. host isolated from the network, account disabled, process stopped.",
    },
  ],
};

const RESOLVED: IncidentTransition = {
  id: "resolved",
  label: "Resolved",
  hint: "The cause is removed: only the closing review is left.",
  title: "Mark as resolved",
  description: "Describe what removed the cause. The incident then waits for the closing review.",
  commentLabel: "What was done",
  commentRequired: true,
  emphasis: "secondary",
  verdicts: [
    {
      id: "resolved",
      status: "RESOLVED",
      label: "Resolved",
      hint: STATUS_INFO.RESOLVED.meaning,
      placeholder: "e.g. malware removed, password reset, vulnerable service patched.",
    },
  ],
};

const ESCALATE: IncidentTransition = {
  id: "escalate",
  label: "Escalate",
  hint: "Hand it over to a senior analyst or to incident response.",
  title: "Escalate the incident",
  description: "Say who takes it over and why, so that nothing is lost in the handover.",
  commentLabel: "Why and to whom",
  commentRequired: true,
  emphasis: "secondary",
  verdicts: [
    {
      id: "escalated",
      status: "ESCALATED",
      label: "Escalated",
      hint: STATUS_INFO.ESCALATED.meaning,
      placeholder: "e.g. lateral movement suspected, handed over to the incident response team.",
    },
  ],
};

const BACK_TO_INVESTIGATION: IncidentTransition = {
  id: "back-to-investigation",
  label: "Back to investigation",
  hint: "Something is still unclear.",
  title: "Return to the investigation",
  description: "The incident moves back to Investigating. Say what is still unclear.",
  commentLabel: "What is still unclear",
  commentRequired: true,
  emphasis: "secondary",
  verdicts: [
    {
      id: "investigating",
      status: "INVESTIGATING",
      label: "Investigating",
      hint: STATUS_INFO.INVESTIGATING.meaning,
      placeholder: "e.g. a second host shows the same activity.",
    },
  ],
};

const CLOSE: IncidentTransition = {
  id: "close",
  label: "Close incident",
  hint: "Write the closing summary and close it.",
  title: "Close the incident",
  description: "The summary stays with the incident and is what anyone looking at it later reads first.",
  commentLabel: "Closing summary",
  commentRequired: true,
  emphasis: "primary",
  verdicts: [
    {
      id: "closed",
      status: "CLOSED",
      label: "Closed",
      hint: STATUS_INFO.CLOSED.meaning,
      placeholder: "Root cause, what was done, anything left to watch.",
    },
  ],
};

const REOPEN: IncidentTransition = {
  id: "reopen",
  label: "Reopen",
  hint: "New information: investigate again.",
  title: "Reopen the incident",
  description: "The incident moves back to Investigating. Say what changed.",
  commentLabel: "Why it is reopened",
  commentRequired: true,
  emphasis: "secondary",
  verdicts: [
    {
      id: "investigating",
      status: "INVESTIGATING",
      label: "Investigating",
      hint: STATUS_INFO.INVESTIGATING.meaning,
      placeholder: "e.g. the same activity came back on this host.",
    },
  ],
};

/** The decisions offered for the current status, most likely first. */
export function transitionsFor(status: IncidentStatus): IncidentTransition[] {
  switch (status) {
    case "NEW":
      return [START_INVESTIGATION, NOT_A_THREAT, TRIAGED_LATER];
    case "TRIAGED":
      return [{ ...START_INVESTIGATION, label: "Start investigation" }, NOT_A_THREAT];
    case "INVESTIGATING":
      return [CONTAINED, RESOLVED, NOT_A_THREAT, ESCALATE];
    case "ESCALATED":
      return [CONTAINED, RESOLVED, NOT_A_THREAT];
    case "CONTAINED":
      return [{ ...RESOLVED, emphasis: "primary" }, BACK_TO_INVESTIGATION];
    case "RESOLVED":
      return [CLOSE, BACK_TO_INVESTIGATION];
    case "CLOSED":
    case "FALSE_POSITIVE":
      return [REOPEN];
  }
}

/** Statuses whose change must be explained: they stop, end or hand over the work. */
const COMMENT_REQUIRED: ReadonlySet<IncidentStatus> = new Set([
  "ESCALATED",
  "CONTAINED",
  "RESOLVED",
  "CLOSED",
  "FALSE_POSITIVE",
]);

/** Any status change, for the header menu: the guide covers the usual ones. */
export function directTransition(from: IncidentStatus, to: IncidentStatus): IncidentTransition {
  const info = STATUS_INFO[to];
  const reopening = isClosedStatus(from) && !isClosedStatus(to);
  return {
    id: `set-${to.toLowerCase()}`,
    label: info.label,
    hint: info.meaning,
    title: `Change status to ${info.label}`,
    description: info.meaning,
    commentLabel: "Reason",
    commentRequired: COMMENT_REQUIRED.has(to) || reopening,
    emphasis: "secondary",
    verdicts: [
      {
        id: to.toLowerCase(),
        status: to,
        label: info.label,
        hint: info.meaning,
        placeholder: "Why the status changes.",
      },
    ],
  };
}

/** The comment saved with the status change. */
export function transitionComment(verdict: TransitionVerdict, text: string): string | null {
  const trimmed = text.trim();
  if (!verdict.commentPrefix) return trimmed || null;
  return trimmed ? `${verdict.commentPrefix}: ${trimmed}` : verdict.commentPrefix;
}

export type StatusAuditEvent = {
  event_type?: string | null;
  old_value?: string | null;
  new_value?: string | null;
  comment?: string | null;
  created_by?: string | null;
  created_at?: string | null;
};

export function statusChanges<T extends StatusAuditEvent>(events: readonly T[]): T[] {
  return events.filter((event) => (event.event_type ?? "").toUpperCase() === "STATUS_CHANGE");
}

/** Every status the incident has had, oldest first. */
export function reachedStatuses(events: readonly StatusAuditEvent[]): string[] {
  const changes = statusChanges(events);
  const first = changes[0]?.old_value ?? "NEW";
  return [first, ...changes.map((event) => event.new_value ?? "")].filter(Boolean);
}

export type IncidentOutcome = {
  verdict: string;
  comment: string | null;
  by: string | null;
  at: string | null;
};

/** How a closed incident was closed, from its last status change. */
export function closingOutcome(
  status: IncidentStatus,
  events: readonly StatusAuditEvent[],
): IncidentOutcome | null {
  if (!isClosedStatus(status)) return null;
  const last = statusChanges(events)
    .filter((event) => normalizeStatus(event.new_value) === status)
    .at(-1);
  let comment = last?.comment?.trim() || null;
  let verdict = STATUS_INFO[status].label;
  if (status === "CLOSED" && comment?.startsWith(EXPECTED_ACTIVITY_PREFIX)) {
    verdict = EXPECTED_ACTIVITY_PREFIX;
    comment = comment.slice(EXPECTED_ACTIVITY_PREFIX.length).replace(/^:\s*/, "") || null;
  }
  return {
    verdict,
    comment,
    by: last?.created_by ?? null,
    at: last?.created_at ?? null,
  };
}

/** Closed as harmless: an exception can keep similar alerts from opening incidents. */
export function closedAsHarmless(outcome: IncidentOutcome | null, status: IncidentStatus): boolean {
  return status === "FALSE_POSITIVE" || outcome?.verdict === EXPECTED_ACTIVITY_PREFIX;
}
