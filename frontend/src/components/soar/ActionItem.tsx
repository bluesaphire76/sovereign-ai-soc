"use client";

import type { ReactNode } from "react";
import Link from "next/link";
import { EnterpriseBadge, EnterpriseSeverityBadge } from "@/components/enterprise";
import { formatDateTime, humanizeLabel, relativeTime } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import { ACTION_STATES, minutesLabel, timeLeft, type SoarAction } from "@/lib/soar";

/** What the executor found when it tried the action without changing anything. */
export function DryRunResult({ action }: { action: SoarAction }) {
  const result = action.dry_run;

  if (!action.dry_run_at || !result) {
    return (
      <p role="status" className="text-sm leading-6 text-slate-400">
        Dry run in progress...
      </p>
    );
  }

  return (
    <div className="space-y-1 text-sm leading-6">
      <p className={result.ok ? SOC_TONE_CLASSES.success.text : SOC_TONE_CLASSES.danger.text}>
        {result.ok ? "Dry run passed" : "The dry run found a problem"}
        <span className="text-xs text-slate-500"> · {relativeTime(action.dry_run_at)}</span>
      </p>
      <ul className="max-w-3xl list-disc space-y-0.5 pl-5">
        {result.problems.map((text) => (
          <li key={text} className={SOC_TONE_CLASSES.danger.text}>
            {text}
          </li>
        ))}
        {result.warnings.map((text) => (
          <li key={text} className={SOC_TONE_CLASSES.warning.text}>
            {text}
          </li>
        ))}
        {result.steps.map((text) => (
          <li key={text} className="text-slate-400">
            {text}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** One action on a device, as a list row. */
export default function ActionItem({
  action,
  showIncident = true,
  showState = true,
  buttons,
}: {
  action: SoarAction;
  showIncident?: boolean;
  /** False in a list where every action has the same state. */
  showState?: boolean;
  buttons?: ReactNode;
}) {
  const state = ACTION_STATES[action.state];
  const waiting = action.state === "REQUESTED";
  const inForce = action.state === "APPLYING" || action.state === "ACTIVE";

  return (
    <li className="flex flex-col gap-3 py-4 first:pt-0 last:pb-0 md:flex-row md:items-start md:justify-between">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-medium text-slate-100">
            {action.title}: <span className="font-mono">{action.target}</span>
          </span>
          {showState && (
            <EnterpriseBadge tone={state.tone} size="compact">
              {state.label}
            </EnterpriseBadge>
          )}
          {waiting && (
            <EnterpriseSeverityBadge value={action.risk} size="compact">
              {humanizeLabel(action.risk)} risk
            </EnterpriseSeverityBadge>
          )}
        </div>
        <p className="text-xs leading-5 text-slate-500">
          {action.device_name} · {minutesLabel(action.minutes)}
          {inForce && action.expires_at && (
            <span className="text-slate-300">
              {" "}
              · ends {timeLeft(action.expires_at)} ({formatDateTime(action.expires_at)})
            </span>
          )}
          {showIncident && action.incident_id && (
            <>
              {" · "}
              <Link
                href={`/incidents/${action.incident_id}`}
                className={cx("text-cyan-300 hover:underline", SOC_CONTROL_CLASSES.focus)}
              >
                Incident #{action.incident_id}
              </Link>
            </>
          )}
          {" · "}asked by {action.requested_by_username ?? "an analyst"}
          {action.requested_via === "MCP" && " through an AI assistant"} {relativeTime(action.requested_at)}
          {action.decided_by_username &&
            ` · ${action.state === "REJECTED" ? "rejected" : "approved"} by ${action.decided_by_username}`}
        </p>
        <p className="max-w-3xl break-words text-sm leading-6 text-slate-300">{action.reason}</p>
        {waiting && <DryRunResult action={action} />}
        {action.problem && (
          <p role="alert" className={cx("max-w-3xl text-sm leading-6", SOC_TONE_CLASSES.warning.text)}>
            {action.problem}
          </p>
        )}
        {action.outcome && (
          <p className="max-w-3xl text-sm leading-6 text-slate-400">
            {action.closed_at && `${formatDateTime(action.closed_at)}: `}
            {action.outcome}
          </p>
        )}
      </div>
      {buttons && <div className="flex shrink-0 flex-wrap gap-2">{buttons}</div>}
    </li>
  );
}
