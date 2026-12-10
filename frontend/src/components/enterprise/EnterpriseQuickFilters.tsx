"use client";

import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

export type EnterpriseQuickFilter<T extends string = string> = {
  id: T;
  label: string;
  count?: number | null;
  /** Draws attention to the count when it is not zero. */
  alert?: boolean;
};

type EnterpriseQuickFiltersProps<T extends string> = {
  label: string;
  items: readonly EnterpriseQuickFilter<T>[];
  value: T | null;
  onChange: (id: T) => void;
  className?: string;
};

/**
 * Saved views of a list, with their counts. They replace a strip of metric
 * cards: the number and the filter that shows those rows are the same control.
 */
export default function EnterpriseQuickFilters<T extends string>({
  label,
  items,
  value,
  onChange,
  className,
}: EnterpriseQuickFiltersProps<T>) {
  return (
    <div role="group" aria-label={label} className={cx("flex flex-wrap gap-2", className)}>
      {items.map((item) => {
        const selected = item.id === value;
        const count = item.count ?? null;

        return (
          <button
            key={item.id}
            type="button"
            aria-pressed={selected}
            onClick={() => onChange(item.id)}
            className={cx(
              "inline-flex h-8 items-center gap-2 rounded-full border px-3 text-sm transition",
              SOC_CONTROL_CLASSES.focus,
              selected
                ? "border-cyan-600 bg-cyan-950 text-slate-100"
                : "border-slate-800 bg-slate-900 text-slate-300 hover:border-slate-700 hover:text-slate-100",
              !selected && count === 0 && "text-slate-500"
            )}
          >
            {item.label}
            {count !== null && (
              <span
                className={cx(
                  "text-xs font-semibold tabular-nums",
                  item.alert && count > 0 ? "text-orange-300" : "text-slate-400"
                )}
              >
                {count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
