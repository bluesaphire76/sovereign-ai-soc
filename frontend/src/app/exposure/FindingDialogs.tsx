"use client";

import { useState, type FormEvent } from "react";
import Link from "next/link";
import { ExternalLink } from "lucide-react";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseButton,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseModal,
  type EnterpriseMenuItem,
} from "@/components/enterprise";
import { ENTERPRISE_BUTTON_TONE_CLASSES } from "@/components/enterprise/EnterpriseButton";
import { formatDateTime, relativeTime } from "@/lib/format";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";
import { errorMessage, sendJson } from "./api";
import {
  DialogSection,
  FactGrid,
  FindingSourceBadge,
  FindingStatusBadge,
  KevBadge,
  RiskLabel,
  type Fact,
} from "./components";
import {
  epssPercentileLabel,
  findingSourceHint,
  formatCvss,
  formatDay,
  formatEpss,
  isCveId,
  nvdUrl,
} from "./format";
import type { AnalystFindingStatus, ExposureFinding } from "./types";

export type FindingDecision = Exclude<AnalystFindingStatus, "OPEN">;

const DECISIONS: Record<FindingDecision, { title: string; confirm: string; hint: string; placeholder: string }> = {
  ACCEPTED: {
    title: "Accept the risk",
    confirm: "Accept risk",
    hint: "The finding leaves the open list and no longer counts in the exposure score.",
    placeholder: "Why the risk is acceptable, the compensating control, until when...",
  },
  FALSE_POSITIVE: {
    title: "Mark as a false positive",
    confirm: "Mark false positive",
    hint: "Use it when the host is not affected, for example a backported fix or a feature that is not installed.",
    placeholder: "Why the host is not affected...",
  },
};

/** The analyst decisions a finding allows; empty for fixed findings, which only the engine changes. */
export function findingMenuItems(
  finding: ExposureFinding,
  handlers: {
    onDecide: (finding: ExposureFinding, decision: FindingDecision) => void;
    onReopen: (finding: ExposureFinding) => void;
  }
): EnterpriseMenuItem[] {
  if (finding.status === "FIXED") return [];

  const items: EnterpriseMenuItem[] = [];

  if (finding.status !== "ACCEPTED") {
    items.push({
      label: "Accept risk…",
      hint: "Keep it, with a reason",
      onSelect: () => handlers.onDecide(finding, "ACCEPTED"),
    });
  }
  if (finding.status !== "FALSE_POSITIVE") {
    items.push({
      label: "Mark false positive…",
      hint: "The host is not affected",
      onSelect: () => handlers.onDecide(finding, "FALSE_POSITIVE"),
    });
  }
  if (finding.status !== "OPEN") {
    items.push({
      label: "Reopen",
      hint: "Back to the open findings",
      onSelect: () => handlers.onReopen(finding),
    });
  }

  return items;
}

/** Accept a risk or mark a false positive: both need a reason, which the audit keeps. */
export function FindingDecisionDialog({
  finding,
  decision,
  onClose,
  onDone,
}: {
  finding: ExposureFinding;
  decision: FindingDecision;
  onClose: () => void;
  onDone: (updated: ExposureFinding | null) => void;
}) {
  const [reason, setReason] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const copy = DECISIONS[decision];

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!reason.trim() || saving) return;

    try {
      setSaving(true);
      setError(null);
      const updated = await sendJson<ExposureFinding>(`/exposure/findings/${finding.id}`, "PATCH", {
        status: decision,
        reason: reason.trim(),
      });
      onDone(updated);
    } catch (err) {
      setError(errorMessage(err));
      setSaving(false);
    }
  }

  return (
    <EnterpriseModal
      open
      title={`${copy.title}: ${finding.cve_id}`}
      description={[finding.asset?.name, finding.package_name].filter(Boolean).join(" · ") || undefined}
      onClose={onClose}
      closeDisabled={saving}
    >
      <form onSubmit={submit} className="space-y-4">
        <EnterpriseField label="Reason" hint={copy.hint}>
          <textarea
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            rows={4}
            maxLength={1000}
            required
            disabled={saving}
            placeholder={copy.placeholder}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>

        {error && <EnterpriseErrorState title="The finding was not changed" message={error} />}

        <div className="flex flex-wrap justify-end gap-2 border-t border-slate-800 pt-4">
          <EnterpriseButton onClick={onClose} disabled={saving}>
            Cancel
          </EnterpriseButton>
          <EnterpriseButton tone="primary" type="submit" disabled={saving || !reason.trim()}>
            {saving ? "Saving..." : copy.confirm}
          </EnterpriseButton>
        </div>
      </form>
    </EnterpriseModal>
  );
}

function detailText(details: Record<string, unknown>, ...keys: string[]) {
  for (const key of keys) {
    const value = details[key];
    if (typeof value === "string" && value.trim()) return value.trim();
  }
  return null;
}

/** One finding in full: scores, exploitation, where it was seen and the last decision. */
export function FindingDetailsDialog({
  finding,
  canOperate,
  busy,
  onClose,
  onDecide,
  onReopen,
}: {
  finding: ExposureFinding;
  canOperate: boolean;
  busy: boolean;
  onClose: () => void;
  onDecide: (finding: ExposureFinding, decision: FindingDecision) => void;
  onReopen: (finding: ExposureFinding) => void;
}) {
  const description = detailText(finding.details, "description", "summary", "cve_description");
  const isCheck = finding.source === "check";
  const checkId = detailText(finding.details, "check_id");
  const evidence = detailText(finding.details, "evidence");
  const remediation = detailText(finding.details, "remediation");
  const percentile = epssPercentileLabel(finding.epss_percentile);
  const actions = canOperate ? findingMenuItems(finding, { onDecide, onReopen }) : [];

  const facts: Fact[] = [
    { label: "Status", value: <FindingStatusBadge status={finding.status} /> },
    { label: "Risk", value: <RiskLabel band={finding.risk_band} score={finding.risk_score} /> },
    {
      label: "CVSS",
      value:
        typeof finding.cvss_score === "number"
          ? `${formatCvss(finding.cvss_score)}${finding.cvss_version ? ` (v${finding.cvss_version})` : ""}${finding.cvss_severity ? ` · ${finding.cvss_severity.toLowerCase()}` : ""}`
          : isCheck
            ? `Not applicable · check severity ${(finding.cvss_severity ?? "medium").toLowerCase()}`
            : "Not scored yet",
    },
    {
      label: "EPSS",
      value:
        finding.epss_score === null
          ? "No score"
          : `${formatEpss(finding.epss_score)} chance of exploitation in 30 days${percentile ? ` · ${percentile}` : ""}`,
    },
    {
      label: "Known exploited",
      value: finding.kev ? (
        <span className="inline-flex flex-wrap items-center gap-2">
          <KevBadge finding={finding} />
          <span>
            {[
              finding.kev_date_added ? `added ${formatDay(finding.kev_date_added)}` : null,
              finding.kev_due_date ? `due ${formatDay(finding.kev_due_date)}` : null,
              finding.kev_ransomware === "Known" ? "used by ransomware" : null,
            ]
              .filter(Boolean)
              .join(" · ")}
          </span>
        </span>
      ) : (
        "Not in the CISA KEV catalogue"
      ),
    },
    {
      label: "Source",
      value: (
        <span className="inline-flex flex-wrap items-center gap-2">
          <FindingSourceBadge finding={finding} />
          <span className="text-xs text-slate-500">{findingSourceHint(finding)}</span>
        </span>
      ),
    },
    {
      label: "Asset",
      value: finding.asset ? (
        <Link
          href={`/exposure/assets?focus=${finding.asset.id}`}
          className={cx("rounded-sm text-cyan-300 hover:text-cyan-200", SOC_CONTROL_CLASSES.focus)}
        >
          {finding.asset.name}
          {finding.asset.name !== finding.asset.ip ? ` (${finding.asset.ip})` : ""}
        </Link>
      ) : (
        `Asset #${finding.asset_id}`
      ),
    },
    {
      label: "Package or service",
      value: [finding.package_name, finding.package_version].filter(Boolean).join(" ") || "-",
    },
    {
      label: "First seen",
      value: finding.first_seen ? `${relativeTime(finding.first_seen)} · ${formatDateTime(finding.first_seen)}` : "-",
    },
    {
      label: finding.status === "FIXED" ? "Fixed" : "Last seen",
      value:
        finding.status === "FIXED"
          ? formatDateTime(finding.fixed_at)
          : finding.last_seen
            ? `${relativeTime(finding.last_seen)} · ${formatDateTime(finding.last_seen)}`
            : "-",
    },
    ...(isCheck && checkId && checkId !== finding.cve_id ? [{ label: "Check", value: checkId, mono: true }] : []),
    ...(evidence ? [{ label: "Evidence", value: evidence, mono: true, wide: true }] : []),
    ...(remediation ? [{ label: "Remediation", value: remediation, wide: true }] : []),
    ...(finding.cvss_vector
      ? [{ label: "CVSS vector", value: finding.cvss_vector, mono: true, wide: true }]
      : []),
  ];

  return (
    <EnterpriseModal
      open
      title={finding.cve_id}
      description={finding.title ?? undefined}
      onClose={onClose}
      closeDisabled={busy}
      className="!w-[min(44rem,calc(100vw-2rem))]"
      actions={
        <>
          {isCveId(finding.cve_id) && (
          <a
            href={nvdUrl(finding.cve_id)}
            target="_blank"
            rel="noopener noreferrer"
            className={cx(
              "mr-auto inline-flex h-9 items-center gap-2 whitespace-nowrap rounded-lg border px-3 text-sm font-medium transition",
              ENTERPRISE_BUTTON_TONE_CLASSES.ghost,
              SOC_CONTROL_CLASSES.focus
            )}
          >
            <ExternalLink aria-hidden="true" className="h-4 w-4" />
            Open in NVD
            <span className="sr-only">(opens in a new tab)</span>
          </a>
          )}
          {actions.map((item) => (
            <EnterpriseButton key={item.label} onClick={item.onSelect} disabled={busy}>
              {item.label}
            </EnterpriseButton>
          ))}
          <EnterpriseButton onClick={onClose} disabled={busy} tone={actions.length > 0 ? "ghost" : "secondary"}>
            Close
          </EnterpriseButton>
        </>
      }
    >
      <div className="space-y-5">
        {description && <p className="text-sm leading-6 text-slate-300">{description}</p>}
        <FactGrid facts={facts} />
        {finding.status !== "OPEN" && (finding.status_reason || finding.status_changed_by) && (
          <DialogSection title="Last decision">
            <p className="text-sm leading-6 text-slate-200">{finding.status_reason ?? "No reason given."}</p>
            <p className="mt-1 text-xs text-slate-500">
              {[finding.status_changed_by, formatDateTime(finding.status_changed_at, "")]
                .filter(Boolean)
                .join(" · ")}
            </p>
          </DialogSection>
        )}
      </div>
    </EnterpriseModal>
  );
}
