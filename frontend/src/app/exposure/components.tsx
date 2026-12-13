"use client";

import { useEffect, useState, type ReactNode } from "react";
import { ExternalLink } from "lucide-react";
import { EnterpriseBadge, EnterpriseSeverityLabel } from "@/components/enterprise";
import { fetchCurrentUser, getStoredUser, type AuthUser } from "@/lib/auth";
import { SOC_CONTROL_CLASSES, SOC_TONE_CLASSES, cx, type SocTone } from "@/lib/semantic-styles";
import {
  assetSourceLabel,
  findingSourceHint,
  findingSourceLabel,
  findingStatusLabel,
  findingStatusTone,
  formatDay,
  isCveId,
  nvdUrl,
  scanStatus,
} from "./format";
import type { AssetSource, ExposureFinding, FindingStatus, RiskBand, ScanStatus } from "./types";

/** The signed-in user and what the exposure pages let that role do. */
export function useExposureUser() {
  const [user, setUser] = useState<AuthUser | null>(null);

  useEffect(() => {
    fetchCurrentUser()
      .then(setUser)
      .catch(() => setUser(getStoredUser()));
  }, []);

  const role = user?.role ?? null;

  return {
    user,
    isAdmin: role === "ADMIN",
    /** Classify findings and describe assets. */
    canOperate: role === "ADMIN" || role === "ANALYST",
  };
}

/** Dot, band and score, as in every other risk column. */
export function RiskLabel({
  band,
  score,
  className,
}: {
  band: RiskBand | null | undefined;
  score?: number | null;
  className?: string;
}) {
  return <EnterpriseSeverityLabel severity={band} score={score} className={className} />;
}

/** CVSS severity from the base score (CVSS v3/v4 ranges). */
function cvssTone(score: number | null | undefined, severity: string | null | undefined): SocTone {
  const named = (severity ?? "").toUpperCase();
  if (named === "CRITICAL") return "critical";
  if (named === "HIGH") return "high";
  if (named === "MEDIUM") return "medium";
  if (named === "LOW") return "low";
  if (typeof score !== "number") return "neutral";
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return score > 0 ? "low" : "neutral";
}

/** "CVSS 8.1", coloured by CVSS severity; the tooltip has version and vector. */
export function CvssBadge({
  finding,
  className,
  showLabel = true,
}: {
  finding: Pick<ExposureFinding, "cvss_score" | "cvss_version" | "cvss_severity" | "cvss_vector">;
  className?: string;
  /** False in a column already headed "CVSS". */
  showLabel?: boolean;
}) {
  if (typeof finding.cvss_score !== "number") {
    return (
      <EnterpriseBadge tone="neutral" size="compact" className={className} title="No CVSS score published yet">
        {showLabel ? "CVSS -" : "-"}
      </EnterpriseBadge>
    );
  }

  const title = [
    `CVSS${finding.cvss_version ? ` v${finding.cvss_version}` : ""} base score ${finding.cvss_score.toFixed(1)}`,
    finding.cvss_severity ? finding.cvss_severity.toLowerCase() : null,
    finding.cvss_vector,
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <EnterpriseBadge
      tone={cvssTone(finding.cvss_score, finding.cvss_severity)}
      size="compact"
      className={cx("tabular-nums", className)}
      title={title}
    >
      {showLabel ? "CVSS " : ""}
      {finding.cvss_score.toFixed(1)}
    </EnterpriseBadge>
  );
}

export function KevBadge({
  finding,
}: {
  finding: Pick<ExposureFinding, "kev" | "kev_due_date" | "kev_date_added" | "kev_ransomware">;
}) {
  if (!finding.kev) return null;

  const title = [
    "In the CISA Known Exploited Vulnerabilities catalogue",
    finding.kev_date_added ? `added ${formatDay(finding.kev_date_added)}` : null,
    finding.kev_due_date ? `remediation due ${formatDay(finding.kev_due_date)}` : null,
    finding.kev_ransomware === "Known" ? "used in ransomware campaigns" : null,
  ]
    .filter(Boolean)
    .join(", ");

  return (
    <EnterpriseBadge tone="critical" size="compact" title={title}>
      KEV
    </EnterpriseBadge>
  );
}

export function AssetSourceBadges({ sources }: { sources: readonly (AssetSource | string)[] }) {
  if (sources.length === 0) return <span className="text-slate-500">-</span>;

  return (
    <span className="flex flex-wrap gap-1">
      {sources.map((source) => (
        <EnterpriseBadge key={source} tone="neutral" size="compact">
          {assetSourceLabel(source)}
        </EnterpriseBadge>
      ))}
    </span>
  );
}

export function FindingSourceBadge({
  finding,
}: {
  finding: Pick<ExposureFinding, "source" | "confidence">;
}) {
  return (
    <EnterpriseBadge
      tone={finding.confidence === "confirmed" ? "primary" : "neutral"}
      size="compact"
      title={findingSourceHint(finding)}
    >
      {findingSourceLabel(finding)}
    </EnterpriseBadge>
  );
}

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  return (
    <EnterpriseBadge tone={findingStatusTone(status)} size="compact">
      {findingStatusLabel(status)}
    </EnterpriseBadge>
  );
}

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const { label, tone } = scanStatus(status);

  return (
    <EnterpriseBadge tone={tone} size="compact" aria-label={`Scan status: ${label}`}>
      {label}
    </EnterpriseBadge>
  );
}

/** The CVE id with a link to its NVD page, which opens in a new tab. */
export function NvdLink({ cve, className }: { cve: string; className?: string }) {
  if (!isCveId(cve)) return null;

  return (
    <a
      href={nvdUrl(cve)}
      target="_blank"
      rel="noopener noreferrer"
      title={`${cve} on the NVD website (opens in a new tab)`}
      aria-label={`${cve} on the NVD website (opens in a new tab)`}
      className={cx(
        "inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-sm text-slate-500 hover:text-cyan-300",
        SOC_CONTROL_CLASSES.focus,
        className
      )}
    >
      <ExternalLink aria-hidden="true" className="h-3.5 w-3.5" />
    </a>
  );
}

export type Fact = { label: string; value: ReactNode; wide?: boolean; mono?: boolean };

/** Short facts side by side, for dialogs. */
export function FactGrid({ facts, className }: { facts: Fact[]; className?: string }) {
  return (
    <dl className={cx("grid gap-x-6 gap-y-3 sm:grid-cols-2", className)}>
      {facts.map((fact) => (
        <div key={fact.label} className={cx("min-w-0", fact.wide && "sm:col-span-2")}>
          <dt className="text-xs text-slate-500">{fact.label}</dt>
          <dd
            className={cx(
              "mt-0.5 break-words text-sm leading-6 text-slate-200",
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

/** A coloured panel with one message: information, a warning or a confirmation. */
export function Notice({
  tone,
  icon,
  children,
  className,
}: {
  tone: SocTone;
  icon?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      role="status"
      className={cx(
        "flex items-start gap-2.5 rounded-lg border px-3 py-2.5 text-sm leading-6",
        SOC_TONE_CLASSES[tone].panel,
        SOC_TONE_CLASSES[tone].text,
        className
      )}
    >
      {icon && <span className="mt-1 shrink-0">{icon}</span>}
      <div className="min-w-0 flex-1 break-words">{children}</div>
    </div>
  );
}

export function LegendDot({ color, label }: { color: string; label: string }) {
  return (
    <span className="flex items-center gap-1.5">
      <span aria-hidden="true" className="h-2 w-2 rounded-sm" style={{ background: color }} />
      {label}
    </span>
  );
}
