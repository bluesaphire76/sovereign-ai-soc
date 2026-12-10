"use client";

import { FileSearch } from "lucide-react";
import {
  EnterpriseButton,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseModal,
  ENTERPRISE_FIELD_CLASS,
} from "@/components/enterprise";
import { formatDateTime } from "@/lib/format";
import { matcherKindLabel } from "./entries";
import {
  operationStateTone,
  reviewTone,
  scopeTone,
  type OperationItem,
} from "./operations";
import {
  DialogSection,
  FactGrid,
  Notice,
  StatusText,
  countLabel,
  formatDay,
  plainLabel,
  validationLabel,
  type Fact,
} from "./shared";

type OperationEventMatch = {
  source_table: string;
  id: number;
  source: string | null;
  timestamp: string | null;
  agent: string | null;
  rule_id: string | null;
  rule_description: string | null;
  level: number | null;
  severity_bucket?: string | null;
  risk_score?: number | null;
  event_count: number | null;
  payload_preview: string;
};

export type MatchedEventsResponse = {
  item: OperationItem;
  matches: OperationEventMatch[];
  observed_count: number;
  matcher_too_slow: boolean;
  scan_limit: number;
  count_source: string;
  generated_at: string;
};

export type MatchPreviewResponse = {
  preview: {
    scope_classification: {
      classification: string;
      reasons: string[];
    };
    observed_count: number;
    matcher_too_slow: boolean;
    scan_limit: number;
    count_source: string;
  };
  matches: OperationEventMatch[];
  generated_at: string;
};

export type ReviewForm = { date: string; notes: string; status: string };

const REVIEW_DECISIONS = [
  { value: "reviewed", label: "Reviewed, keep it" },
  { value: "needs_follow_up", label: "Needs follow-up" },
  { value: "risk_accepted", label: "Risk accepted" },
];

const DUE_REASONS: Record<string, string> = {
  missing_expiration: "no expiry date",
  expires_soon: "expires soon",
};

/** One control: why it exists, how wide it is, what it matched, and the review itself. */
export default function ReviewDialog({
  canPreview,
  canReview,
  error,
  form,
  item,
  matches,
  message,
  preview,
  running,
  onChange,
  onClose,
  onExtendReview,
  onMarkReviewed,
  onPreview,
}: {
  canPreview: boolean;
  canReview: boolean;
  error: string | null;
  form: ReviewForm;
  item: OperationItem;
  matches: MatchedEventsResponse | null;
  message: string | null;
  preview: MatchPreviewResponse | null;
  running: boolean;
  onChange: (form: ReviewForm) => void;
  onClose: () => void;
  onExtendReview: () => void;
  onMarkReviewed: () => void;
  onPreview: () => void;
}) {
  const dueReasons = (item.review_due_reasons ?? []).map(
    (reason) => DUE_REASONS[reason] ?? plainLabel(reason).toLowerCase()
  );
  const facts: Fact[] = [
    {
      label: "State",
      value: <StatusText tone={operationStateTone(item.state)}>{plainLabel(item.state)}</StatusText>,
    },
    {
      label: "Review",
      value: (
        <StatusText tone={reviewTone(item.review_status)}>
          {plainLabel(item.review_status)}
          {dueReasons.length > 0 && item.review_status !== "expired" ? `: ${dueReasons.join(", ")}` : ""}
        </StatusText>
      ),
    },
    { label: "Expires", value: formatDay(item.expires_at, "No expiry date") },
    {
      label: "Scope",
      value: (
        <StatusText tone={scopeTone(item.scope_classification)}>
          {plainLabel(item.scope_classification)}: {item.scope || "-"}
        </StatusText>
      ),
    },
    { label: "Owner", value: item.owner || "-" },
    {
      label: "Last review",
      value: item.reviewed_at
        ? `${formatDateTime(item.reviewed_at)}${item.reviewed_by ? ` by ${item.reviewed_by}` : ""}`
        : "Never",
    },
    { label: "Validation", value: validationLabel(item.validation_status) },
    { label: "Affected services", value: item.affected_services.join(", ") || "None" },
    ...(item.scope_reasons.length > 0
      ? [{ label: "Why this scope rating", value: item.scope_reasons.join("; "), wide: true }]
      : []),
    ...(item.business_reason
      ? [{ label: "Reason for the control", value: item.business_reason, wide: true }]
      : []),
    {
      label: `Matches (${matcherKindLabel(item.matcher_kind).toLowerCase()})`,
      value: (
        <span className="line-clamp-4 whitespace-pre-wrap font-mono text-[13px]" title={item.matcher_value}>
          {item.matcher_value || "-"}
        </span>
      ),
      wide: true,
    },
    ...(!canReview && item.review_notes
      ? [{ label: "Review notes", value: item.review_notes, wide: true }]
      : []),
  ];

  return (
    <EnterpriseModal
      open
      title={item.name}
      description={`${plainLabel(item.type)} · ${plainLabel(item.source_system || item.source)} · ${item.rule_key}`}
      onClose={onClose}
      closeDisabled={running}
      className="!w-[min(52rem,calc(100vw-2rem))]"
    >
      <div className="space-y-4 py-1">
        <FactGrid facts={facts} />

        <MatchEvidence
          canPreview={canPreview}
          failed={Boolean(error)}
          matches={matches}
          preview={preview}
          running={running}
          onPreview={onPreview}
        />

        {canReview && (
          <DialogSection title="Your review">
            <fieldset disabled={running} className="grid min-w-0 gap-4 sm:grid-cols-2">
              <EnterpriseField
                label="Notes"
                hint="Saved with the decision, and used as the reason when you extend the expiry date."
                className="sm:col-span-2"
              >
                <textarea
                  value={form.notes}
                  onChange={(event) => onChange({ ...form, notes: event.target.value })}
                  rows={2}
                  className={ENTERPRISE_FIELD_CLASS}
                />
              </EnterpriseField>

              <div className="flex items-end gap-2">
                <EnterpriseField label="Decision" className="flex-1">
                  <select
                    value={form.status}
                    onChange={(event) => onChange({ ...form, status: event.target.value })}
                    className={ENTERPRISE_FIELD_CLASS}
                  >
                    {REVIEW_DECISIONS.map((decision) => (
                      <option key={decision.value} value={decision.value}>
                        {decision.label}
                      </option>
                    ))}
                  </select>
                </EnterpriseField>
                <EnterpriseButton
                  tone="primary"
                  onClick={onMarkReviewed}
                  disabled={!canReview || running}
                >
                  Save review
                </EnterpriseButton>
              </div>

              <div className="flex items-end gap-2">
                <EnterpriseField label="New expiry date" className="flex-1">
                  <input
                    type="date"
                    value={form.date}
                    onChange={(event) => onChange({ ...form, date: event.target.value })}
                    className={ENTERPRISE_FIELD_CLASS}
                  />
                </EnterpriseField>
                <EnterpriseButton
                  onClick={onExtendReview}
                  disabled={!canReview || running || !form.date}
                >
                  Extend
                </EnterpriseButton>
              </div>
            </fieldset>
          </DialogSection>
        )}

        {error && <EnterpriseErrorState title="The request failed" message={error} />}
        {message && <Notice tone="success">{message}</Notice>}
      </div>
    </EnterpriseModal>
  );
}

function MatchEvidence({
  canPreview,
  failed,
  matches,
  preview,
  running,
  onPreview,
}: {
  canPreview: boolean;
  failed: boolean;
  matches: MatchedEventsResponse | null;
  preview: MatchPreviewResponse | null;
  running: boolean;
  onPreview: () => void;
}) {
  const result = preview
    ? { events: preview.matches, ...preview.preview }
    : matches
      ? { events: matches.matches, ...matches }
      : null;

  return (
    <DialogSection
      title={preview ? "Preview: events it would match" : "Recent matches"}
      actions={
        canPreview ? (
          <EnterpriseButton
            size="xs"
            onClick={onPreview}
            disabled={!canPreview || running}
            title="Runs the matcher on recent events. Changes nothing."
            icon={<FileSearch aria-hidden="true" className="h-3.5 w-3.5" />}
          >
            Preview matches
          </EnterpriseButton>
        ) : null
      }
    >
      {!result ? (
        <p className="text-sm text-slate-500">{failed ? "Not available." : "Loading..."}</p>
      ) : (
        <>
          <p className="text-sm text-slate-400" title={plainLabel(result.count_source)}>
            {result.observed_count === 0
              ? "No match in the most recent events."
              : `${countLabel(result.observed_count, "match", "matches")} in the most recent events.`}
          </p>
          {result.matcher_too_slow && (
            <p className="mt-1 text-sm text-amber-200">
              The regular expression takes too long, so the count is not complete and the worker would skip the
              entry. Use a simpler expression or alert fields.
            </p>
          )}
          {result.events.length > 0 && (
            <ul className="mt-2 max-h-64 divide-y divide-slate-800 overflow-auto border-t border-slate-800">
              {result.events.map((event) => (
                <li key={`${event.source_table}-${event.id}`} className="py-2">
                  <div className="break-words text-sm text-slate-200">
                    {event.rule_description || `${plainLabel(event.source_table)} #${event.id}`}
                  </div>
                  <div className="text-xs leading-5 text-slate-500">
                    {[
                      formatDateTime(event.timestamp),
                      event.agent,
                      event.rule_id ? `rule ${event.rule_id}` : null,
                      event.level === null ? null : `level ${event.level}`,
                      `${plainLabel(event.source_table)} #${event.id}`,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </div>
                  {event.payload_preview && (
                    <div className="line-clamp-2 break-words font-mono text-xs leading-5 text-slate-500">
                      {event.payload_preview}
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </DialogSection>
  );
}
