import type { ReactNode } from "react";
import {
  SOC_TONE_CLASSES,
  cx,
  type SocTone,
} from "@/lib/semantic-styles";

type EnterpriseMetricTone = SocTone;

const ALERTING_TONES: ReadonlySet<SocTone> = new Set(["danger", "critical", "warning", "high", "medium"]);

type EnterpriseMetricCardProps = {
  title: string;
  value: ReactNode;
  subtitle?: string;
  icon?: ReactNode;
  tone?: EnterpriseMetricTone;
  compact?: boolean;
  stacked?: boolean;
  className?: string;
};

export default function EnterpriseMetricCard({
  title,
  value,
  subtitle,
  icon,
  tone = "neutral",
  compact = true,
  stacked = false,
  className,
}: EnterpriseMetricCardProps) {
  const valueTitle =
    typeof value === "string" || typeof value === "number"
      ? String(value)
      : undefined;
  // Cards stay neutral; only alerting tones colour the value itself.
  const valueTone = ALERTING_TONES.has(tone) ? SOC_TONE_CLASSES[tone].text : undefined;

  return (
    <div
      className={cx(
        "relative min-w-0 rounded-xl border border-slate-800 bg-slate-900 text-slate-100 shadow-sm shadow-black/5",
        compact
          ? "flex min-h-[76px] items-center justify-between gap-3 px-4 py-3"
          : "p-4",
        className
      )}
    >
      <div className="min-w-0">
        <div
          title={title}
          className={cx(
            "truncate text-xs font-medium text-slate-400",
            !compact && Boolean(icon) && "pr-7"
          )}
        >
          {title}
        </div>
        <div className={cx("min-w-0", compact && "mt-0.5", compact && !stacked && "flex items-baseline gap-2")}>
          <span
            title={valueTitle}
            className={
              compact
                ? cx("block text-2xl font-semibold leading-8 tracking-tight", valueTone, stacked ? "break-words" : "max-w-full shrink-0 truncate")
                : cx("mt-1 block break-words text-2xl font-semibold leading-8 tracking-tight", valueTone)
            }
          >
            {value}
          </span>
          {subtitle && (
            <span
              title={subtitle}
              className={cx(
                "text-xs text-slate-500",
                compact ? "block min-w-0 truncate leading-4" : "mt-1 block break-words leading-5"
              )}
            >
              {subtitle}
            </span>
          )}
        </div>
      </div>

      {icon && (
        <div aria-hidden="true" className={cx("shrink-0 rounded-lg p-2", !compact && "absolute right-3 top-3", SOC_TONE_CLASSES[tone].icon)}>
          {icon}
        </div>
      )}
    </div>
  );
}
