"use client";

import { useState, type ReactNode } from "react";
import { ChevronRight, X } from "lucide-react";
import {
  EnterpriseButton,
  EnterpriseConfirmationDialog,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseIconButton,
  EnterpriseModal,
  ENTERPRISE_FIELD_CLASS,
} from "@/components/enterprise";
import type { EnterpriseButtonTone } from "@/components/enterprise/EnterpriseButton";
import { formatDateTime, humanizeLabel } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TONE_CLASSES, cx, type SocTone } from "@/lib/semantic-styles";

/** One thing on this page that waits for somebody. `onOpen` prepares the tab that shows it. */
export type AttentionItem = {
  id: string;
  label: string;
  tone: "danger" | "warning";
  onOpen?: () => void;
};

/** What a panel reports to the page, so that a hidden tab can still ask for attention. */
export type PanelAttention = {
  status: "loading" | "ready" | "error";
  items: AttentionItem[];
};

export const LOADING_ATTENTION: PanelAttention = { status: "loading", items: [] };

/** humanizeLabel plus the product names that it cannot know. */
export function plainLabel(value: string | null | undefined, fallback = "-") {
  return humanizeLabel(value, fallback)
    .replace(/\bwazuh\b/gi, "Wazuh")
    .replace(/\bsuricata\b/gi, "Suricata");
}

export function validationLabel(status: string | null | undefined) {
  const normalized = (status ?? "").toUpperCase();

  if (normalized === "OK") return "Passed";
  if (normalized === "WARNING") return "Passed with warnings";
  if (normalized === "ERROR") return "Failed";

  return plainLabel(status, "Not run");
}

export function countLabel(count: number, singular: string, plural = `${singular}s`) {
  return `${count} ${count === 1 ? singular : plural}`;
}

/** Only the day of a date, for expiry dates. */
export function formatDay(value: string | null | undefined, fallback = "-") {
  return formatDateTime(value, fallback).split(",")[0];
}

/** The text of an API error, whatever shape FastAPI gave to `detail`. */
export async function readApiError(response: Response) {
  const body = (await response.json().catch(() => null)) as { detail?: unknown } | null;
  const detail = body?.detail;

  if (typeof detail === "string" && detail) return detail;

  if (detail && typeof detail === "object") {
    const { message, error } = detail as { message?: unknown; error?: unknown };
    const text = message || error;

    return typeof text === "string" ? text : JSON.stringify(detail);
  }

  return `API returned ${response.status}`;
}

/** A coloured dot and a word. The colour repeats the word, it never replaces it. */
export function StatusText({ tone = "neutral", children }: { tone?: SocTone; children: ReactNode }) {
  return (
    <span className="inline-flex max-w-full items-start gap-2 text-sm leading-5 text-slate-200">
      <span
        aria-hidden="true"
        className={cx("mt-1.5 h-2 w-2 shrink-0 rounded-full", SOC_TONE_CLASSES[tone].dot)}
      />
      <span className="min-w-0 break-words">{children}</span>
    </span>
  );
}

export function Notice({
  tone,
  children,
  onDismiss,
  className,
}: {
  tone: SocTone;
  children: ReactNode;
  onDismiss?: () => void;
  className?: string;
}) {
  return (
    <div
      role="status"
      className={cx(
        "flex items-start gap-3 rounded-lg border px-3 py-2.5 text-sm leading-6",
        SOC_TONE_CLASSES[tone].panel,
        SOC_TONE_CLASSES[tone].text,
        className
      )}
    >
      <div className="min-w-0 flex-1 break-words">{children}</div>
      {onDismiss && (
        <EnterpriseIconButton
          icon={<X aria-hidden="true" className="h-3.5 w-3.5" />}
          label="Dismiss message"
          tooltip=""
          tone="ghost"
          size="xs"
          onClick={onDismiss}
        />
      )}
    </div>
  );
}

export type Fact = { label: string; value: ReactNode; wide?: boolean };

/** Short facts side by side, for dialogs and summaries. */
export function FactGrid({ facts, className }: { facts: Fact[]; className?: string }) {
  return (
    <dl className={cx("grid gap-x-6 gap-y-4 sm:grid-cols-2 lg:grid-cols-3", className)}>
      {facts.map((fact) => (
        <div key={fact.label} className={cx("min-w-0", fact.wide && "sm:col-span-2 lg:col-span-3")}>
          <dt className="text-xs text-slate-500">{fact.label}</dt>
          <dd className="mt-0.5 break-words text-sm leading-6 text-slate-200">{fact.value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function DialogSection({
  title,
  actions,
  children,
}: {
  title: string;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="border-t border-slate-800 pt-4">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
        {actions}
      </div>
      {children}
    </section>
  );
}

/** Technical detail that starts closed, light enough to sit inside a dialog. */
export function TechnicalDetails({ title, children }: { title: string; children: ReactNode }) {
  return (
    <details className="group border-t border-slate-800 pt-3">
      <summary
        className={cx(
          "flex cursor-pointer list-none items-center gap-1.5 rounded-sm text-sm font-medium text-slate-400 hover:text-slate-100 [&::-webkit-details-marker]:hidden",
          SOC_CONTROL_CLASSES.focus
        )}
      >
        <ChevronRight
          aria-hidden="true"
          className="h-4 w-4 shrink-0 transition-transform group-open:rotate-90"
        />
        {title}
      </summary>
      <div className="mt-3">{children}</div>
    </details>
  );
}

export function JsonBlock({ value }: { value: unknown }) {
  return (
    <pre
      tabIndex={0}
      className={cx(
        SOC_CONTROL_CLASSES.panel,
        SOC_CONTROL_CLASSES.focus,
        "max-h-72 overflow-auto p-3 font-mono text-xs leading-5 text-slate-300"
      )}
    >
      {JSON.stringify(value ?? {}, null, 2)}
    </pre>
  );
}

/** The outcome of a validation run: one line, then the findings. */
export function ValidationSummary({
  valid,
  severity,
  errors,
  warnings,
}: {
  valid: boolean;
  severity?: string | null;
  errors: string[];
  warnings: string[];
}) {
  const hasWarning = warnings.length > 0 || severity === "WARNING";
  const tone: SocTone = !valid ? "danger" : hasWarning ? "warning" : "success";

  return (
    <div className="space-y-2">
      <StatusText tone={tone}>
        {!valid ? "Validation failed" : hasWarning ? "Valid, with warnings" : "Validation passed"}
      </StatusText>
      <FindingList title="Must be fixed" tone="danger" items={errors} />
      <FindingList title="Warnings" tone="warning" items={warnings} />
    </div>
  );
}

function FindingList({
  title,
  tone,
  items,
}: {
  title: string;
  tone: "danger" | "warning";
  items: string[];
}) {
  if (items.length === 0) return null;

  return (
    <div className={cx("border-l-2 pl-3", tone === "danger" ? "border-red-400" : "border-orange-400")}>
      <div className={cx("text-xs font-medium", SOC_TONE_CLASSES[tone].text)}>{title}</div>
      <ul className="mt-0.5 space-y-0.5 text-sm leading-6 text-slate-300">
        {items.map((item, index) => (
          <li key={`${index}-${item}`} className="break-words">
            {item}
          </li>
        ))}
      </ul>
    </div>
  );
}

export type ConfigDiff = {
  added: Array<Record<string, unknown>>;
  removed: Array<Record<string, unknown>>;
  modified: Array<{
    rule_id: string;
    name?: string;
    type?: string;
    changes: Record<string, { from: unknown; to: unknown }>;
  }>;
  unchanged_count: number;
  summary: {
    added_count: number;
    removed_count: number;
    modified_count: number;
  };
};

const DIFF_LIST_LIMIT = 6;

export function diffCountsText(summary: ConfigDiff["summary"]) {
  return `${summary.added_count} added, ${summary.removed_count} removed, ${summary.modified_count} changed`;
}

/** What a new version changes, in words, with the raw diff behind a disclosure. */
export function DiffSummary({ diff }: { diff: ConfigDiff }) {
  const { added_count, removed_count, modified_count } = diff.summary;
  const hasChanges = added_count + removed_count + modified_count > 0;

  return (
    <div className="space-y-3 text-sm text-slate-300">
      <p>
        {hasChanges
          ? `${diffCountsText(diff.summary)}, ${diff.unchanged_count} unchanged.`
          : "No differences from the active version."}
      </p>
      {hasChanges && (
        <dl className="space-y-2">
          <DiffNames label="Added" items={diff.added} />
          <DiffNames label="Removed" items={diff.removed} />
          {diff.modified.length > 0 && (
            <div>
              <dt className="text-xs text-slate-500">Changed</dt>
              <dd>
                <ul className="space-y-1">
                  {diff.modified.slice(0, DIFF_LIST_LIMIT).map((entry) => (
                    <li key={entry.rule_id} className="break-words">
                      {entry.name || entry.rule_id}
                      <span className="block text-xs leading-5 text-slate-500">
                        {Object.keys(entry.changes)
                          .map((field) => humanizeLabel(field).toLowerCase())
                          .join(", ") || "-"}
                      </span>
                    </li>
                  ))}
                  {diff.modified.length > DIFF_LIST_LIMIT && (
                    <li className="text-slate-500">
                      and {diff.modified.length - DIFF_LIST_LIMIT} more
                    </li>
                  )}
                </ul>
              </dd>
            </div>
          )}
        </dl>
      )}
      <TechnicalDetails title="Raw diff">
        <JsonBlock value={diff} />
      </TechnicalDetails>
    </div>
  );
}

function DiffNames({ label, items }: { label: string; items: Array<Record<string, unknown>> }) {
  if (items.length === 0) return null;

  return (
    <div>
      <dt className="text-xs text-slate-500">{label}</dt>
      <dd className="break-words">
        {items
          .slice(0, DIFF_LIST_LIMIT)
          .map((item) => String(item.name || item.id || item.type || "unnamed"))
          .join(", ")}
        {items.length > DIFF_LIST_LIMIT ? ` and ${items.length - DIFF_LIST_LIMIT} more` : ""}
      </dd>
    </div>
  );
}

/**
 * Asks for a required reason and, when `confirmation` is given, for an explicit
 * confirmation as a second step. Mount it only while it is needed, so that it
 * always starts empty.
 */
export function ReasonDialog({
  title,
  description,
  reasonLabel,
  confirmation,
  confirmLabel,
  confirmTone = "primary",
  busy,
  error,
  onCancel,
  onConfirm,
}: {
  title: string;
  description?: string;
  reasonLabel: string;
  confirmation?: string;
  confirmLabel: string;
  confirmTone?: Extract<EnterpriseButtonTone, "primary" | "danger">;
  busy: boolean;
  error: string | null;
  onCancel: () => void;
  onConfirm: (reason: string) => void;
}) {
  const [reason, setReason] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const ready = Boolean(reason.trim()) && (!confirmation || confirmed);

  return (
    <EnterpriseModal
      open
      title={title}
      description={description}
      onClose={onCancel}
      closeDisabled={busy}
      actions={
        <>
          <EnterpriseButton onClick={onCancel} disabled={busy}>
            Cancel
          </EnterpriseButton>
          <EnterpriseButton
            tone={confirmTone}
            onClick={() => onConfirm(reason)}
            disabled={busy || !ready}
          >
            {busy ? "Working..." : confirmLabel}
          </EnterpriseButton>
        </>
      }
    >
      <div className="space-y-4">
        {error && <EnterpriseErrorState title="The request failed" message={error} />}
        <EnterpriseField label={reasonLabel} hint="Required. It is kept in the history.">
          <textarea
            required
            rows={3}
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            disabled={busy}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>
        {confirmation && (
          <label className="flex items-start gap-2.5 text-sm leading-6 text-slate-300">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(event) => setConfirmed(event.target.checked)}
              disabled={busy}
              className="mt-1 h-4 w-4 shrink-0"
            />
            <span>{confirmation}</span>
          </label>
        )}
      </div>
    </EnterpriseModal>
  );
}

export function DiscardChangesDialog({
  open,
  onKeep,
  onDiscard,
}: {
  open: boolean;
  onKeep: () => void;
  onDiscard: () => void;
}) {
  return (
    <EnterpriseConfirmationDialog
      open={open}
      title="Discard unsaved changes?"
      description="What you typed has not been saved."
      confirmLabel="Discard"
      cancelLabel="Keep editing"
      onCancel={onKeep}
      onConfirm={onDiscard}
    />
  );
}
