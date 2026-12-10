import { cx, normalizeSeverity, severityIndicatorClasses } from "@/lib/semantic-styles";

type EnterpriseSeverityLabelProps = {
  severity: string | null | undefined;
  score?: number | null;
  className?: string;
};

/** Severity for list rows: a coloured dot, the word and the risk score. */
export default function EnterpriseSeverityLabel({
  severity,
  score,
  className,
}: EnterpriseSeverityLabelProps) {
  const normalized = normalizeSeverity(severity);
  const label = normalized
    ? normalized.charAt(0) + normalized.slice(1).toLowerCase()
    : "Unrated";

  return (
    <span className={cx("inline-flex items-center gap-2 whitespace-nowrap text-sm text-slate-200", className)}>
      <span
        aria-hidden="true"
        className={cx("h-2 w-2 shrink-0 rounded-full", severityIndicatorClasses(normalized))}
      />
      {label}
      {typeof score === "number" && (
        <span className="text-xs tabular-nums text-slate-500">
          <span className="sr-only">risk score </span>
          {score}
        </span>
      )}
    </span>
  );
}
