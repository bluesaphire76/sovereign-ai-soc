"use client";

import { useId, useState } from "react";
import { ArrowRight } from "lucide-react";
import {
  EnterpriseButton,
  EnterpriseModal,
  EnterpriseStatusBadge,
} from "@/components/enterprise";
import {
  STATUS_INFO,
  transitionComment,
  type IncidentStatus,
  type IncidentTransition,
} from "@/lib/incident-workflow";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

type IncidentStatusDialogProps = {
  transition: IncidentTransition;
  currentStatus: IncidentStatus;
  busy: boolean;
  error: string | null;
  onConfirm: (status: IncidentStatus, comment: string | null) => void;
  onCancel: () => void;
};

/**
 * Confirms a status change and asks for the comment saved with it in the
 * lifecycle audit. Mount it only while it is open: every opening starts empty.
 */
export default function IncidentStatusDialog({
  transition,
  currentStatus,
  busy,
  error,
  onConfirm,
  onCancel,
}: IncidentStatusDialogProps) {
  const [verdictId, setVerdictId] = useState(transition.verdicts[0]?.id ?? "");
  const [comment, setComment] = useState("");
  const commentId = useId();
  const hintId = useId();

  const verdict =
    transition.verdicts.find((item) => item.id === verdictId) ?? transition.verdicts[0];
  if (!verdict) return null;

  const missingComment = transition.commentRequired && !comment.trim();
  const target = verdict.status;

  function submit() {
    if (busy || missingComment || !verdict) return;
    onConfirm(target, transitionComment(verdict, comment));
  }

  return (
    <EnterpriseModal
      open
      title={transition.title}
      description={transition.description}
      onClose={onCancel}
      closeDisabled={busy}
      className="w-[min(36rem,calc(100vw-2rem))]"
      actions={
        <>
          <EnterpriseButton tone="secondary" onClick={onCancel} disabled={busy}>
            Cancel
          </EnterpriseButton>
          <EnterpriseButton tone="primary" onClick={submit} disabled={busy || missingComment}>
            {busy ? "Saving..." : `Set to ${STATUS_INFO[target].label}`}
          </EnterpriseButton>
        </>
      }
    >
      <form
        className="space-y-4"
        onSubmit={(event) => {
          event.preventDefault();
          submit();
        }}
      >
        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <EnterpriseStatusBadge value={currentStatus} size="compact">
            {STATUS_INFO[currentStatus].label}
          </EnterpriseStatusBadge>
          <ArrowRight aria-hidden="true" className="h-3.5 w-3.5 text-slate-500" />
          <EnterpriseStatusBadge value={target} size="compact">
            {STATUS_INFO[target].label}
          </EnterpriseStatusBadge>
          <span className="sr-only">
            Status changes from {STATUS_INFO[currentStatus].label} to {STATUS_INFO[target].label}.
          </span>
        </div>

        {transition.verdicts.length > 1 ? (
          <fieldset className="space-y-2">
            <legend className="mb-2 text-sm font-medium text-slate-200">Verdict</legend>
            {transition.verdicts.map((item) => (
              <label
                key={item.id}
                className={cx(
                  "flex cursor-pointer items-start gap-3 rounded-lg border px-3 py-2.5",
                  item.id === verdict.id
                    ? "border-cyan-500/60 bg-cyan-500/[0.08]"
                    : "border-slate-800 bg-slate-950/40 hover:border-slate-700"
                )}
              >
                <input
                  type="radio"
                  name={`${transition.id}-verdict`}
                  value={item.id}
                  checked={item.id === verdict.id}
                  onChange={() => setVerdictId(item.id)}
                  disabled={busy}
                  className="mt-1 accent-cyan-500"
                />
                <span>
                  <span className="block text-sm font-medium text-slate-100">{item.label}</span>
                  <span className="block text-xs leading-5 text-slate-400">{item.hint}</span>
                </span>
              </label>
            ))}
          </fieldset>
        ) : (
          <p className="text-sm leading-6 text-slate-400">{STATUS_INFO[target].meaning}</p>
        )}

        <div className="space-y-1.5">
          <label htmlFor={commentId} className="text-sm font-medium text-slate-200">
            {transition.commentLabel}
            <span className="ml-1.5 font-normal text-slate-500">
              {transition.commentRequired ? "(required)" : "(optional)"}
            </span>
          </label>
          <textarea
            id={commentId}
            value={comment}
            onChange={(event) => setComment(event.target.value)}
            placeholder={verdict.placeholder}
            required={transition.commentRequired}
            aria-describedby={hintId}
            disabled={busy}
            rows={4}
            className={cx(
              SOC_CONTROL_CLASSES.input,
              SOC_CONTROL_CLASSES.focus,
              "w-full px-3 py-2 text-sm leading-6"
            )}
          />
          <p id={hintId} className="text-xs leading-5 text-slate-500">
            Saved in the incident&apos;s lifecycle audit with your user name.
          </p>
        </div>

        {error && (
          <p className="text-sm text-red-300" role="alert">
            The status was not changed: {error}
          </p>
        )}
      </form>
    </EnterpriseModal>
  );
}
