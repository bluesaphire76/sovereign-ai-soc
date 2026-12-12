"use client";

import { useEffect, useState } from "react";
import { AlertTriangle, RefreshCw } from "lucide-react";

import { EnterpriseBadge, EnterpriseButton } from "@/components/enterprise";
import type {
  AssistantScope,
  NormalizedAssistantError,
} from "@/lib/assistant";

const FAILURE_TITLES: Record<NormalizedAssistantError["kind"], string> = {
  aborted: "Request cancelled",
  validation: "Request needs review",
  unauthorized: "Session unavailable",
  forbidden: "Assistant access restricted",
  not_found: "Context unavailable",
  disabled: "Assistant disabled",
  unavailable: "Generation unavailable",
  unknown: "Request failed safely",
};

type AssistantFailureStateProps = {
  error: NormalizedAssistantError;
  scope: AssistantScope;
  onRetry?: () => void | Promise<void>;
};

export function AssistantFailureState({
  error,
  scope,
  onRetry,
}: AssistantFailureStateProps) {
  const retryAvailable = error.retryable && Boolean(onRetry);

  return (
    <div
      role="alert"
      className="border-l-2 border-amber-700 bg-amber-950/20 px-3 py-3 text-xs leading-5 text-amber-100"
    >
      <div className="flex items-start gap-2">
        <AlertTriangle
          aria-hidden="true"
          className="mt-0.5 h-4 w-4 shrink-0 text-amber-300"
        />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <p className="font-semibold">{FAILURE_TITLES[error.kind]}</p>
            <EnterpriseBadge tone="warning" size="compact">
              No answer published
            </EnterpriseBadge>
          </div>
          <p className="mt-1 break-words text-amber-100/90">{error.message}</p>
          <dl className="mt-2 grid gap-x-4 gap-y-1 text-[12px] text-amber-100/70 sm:grid-cols-3">
            <div>
              <dt className="font-medium text-amber-200">Usable result</dt>
              <dd>None returned</dd>
            </div>
            <div>
              <dt className="font-medium text-amber-200">Fallback</dt>
              <dd>No fallback answer returned</dd>
            </div>
            <div>
              <dt className="font-medium text-amber-200">Retry</dt>
              <dd>{retryAvailable ? "Available" : "Not recommended"}</dd>
            </div>
          </dl>
          <p className="mt-2 text-[12px] text-slate-400">
            No {scope} state was changed.
          </p>
          {retryAvailable ? (
            <EnterpriseButton
              onClick={() => void onRetry?.()}
              tone="secondary"
              size="xs"
              icon={<RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />}
              className="mt-3"
            >
              Try again
            </EnterpriseButton>
          ) : null}
        </div>
      </div>
    </div>
  );
}

/**
 * Steps an answer goes through, shown by elapsed time. The service does not
 * report progress, so the step is indicative; the seconds counter and the
 * animation show that the request is still running.
 */
const GENERATION_STEPS: { after: number; label: string }[] = [
  { after: 0, label: "Reading the question" },
  { after: 2, label: "Gathering the platform data" },
  { after: 5, label: "Writing the answer" },
  { after: 15, label: "Checking the answer against the data" },
  { after: 35, label: "Still working, long answers take longer" },
];

export function generationStep(elapsedSeconds: number) {
  let step = GENERATION_STEPS[0];
  for (const candidate of GENERATION_STEPS) {
    if (elapsedSeconds >= candidate.after) step = candidate;
  }
  return step.label;
}

const SKELETON_WIDTHS = ["w-11/12", "w-4/5", "w-3/5"];

export function AssistantGenerationState({ scope }: { scope: AssistantScope }) {
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    const started = Date.now();
    const timer = window.setInterval(() => {
      setElapsed(Math.floor((Date.now() - started) / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  return (
    <div className="min-h-10 space-y-3 text-xs leading-5 text-slate-400">
      <div className="flex items-center gap-2.5">
        <span aria-hidden="true" className="flex h-4 items-end gap-1">
          {[0, 150, 300].map((delay) => (
            <span
              key={delay}
              className="h-1.5 w-1.5 rounded-full bg-cyan-400 motion-safe:animate-bounce"
              style={{ animationDelay: `${delay}ms` }}
            />
          ))}
        </span>
        <p role="status" aria-live="polite" className="font-medium text-slate-200">
          {generationStep(elapsed)}…
        </p>
        <span aria-hidden="true" className="tabular-nums text-slate-500">
          {elapsed} s
        </span>
      </div>
      <div aria-hidden="true" className="max-w-2xl space-y-2">
        {SKELETON_WIDTHS.map((width) => (
          <div
            key={width}
            className={`h-2.5 rounded-full bg-slate-800 motion-safe:animate-pulse ${width}`}
          />
        ))}
      </div>
      <p className="text-[12px] text-slate-500">
        Validating {scope} scope and evidence before publishing the response.
      </p>
    </div>
  );
}
