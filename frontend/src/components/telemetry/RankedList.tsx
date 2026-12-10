import type { ReactNode } from "react";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

export type RankedItem = {
  id: string;
  label: string;
  count: number;
  detail?: ReactNode;
  /** Filters the page on this item. */
  onSelect?: () => void;
};

type RankedListProps = {
  title: string;
  items: RankedItem[];
  limit?: number;
};

/** The most frequent values of one field, with a bar relative to the first. */
export default function RankedList({ title, items, limit = 8 }: RankedListProps) {
  if (items.length === 0) return null;

  const max = Math.max(...items.map((item) => item.count), 1);

  return (
    <section className={cx(SOC_CONTROL_CLASSES.section, "min-w-0 p-5")}>
      <h2 className="mb-4 text-base font-semibold tracking-tight text-slate-100">{title}</h2>
      <ol className="space-y-3">
        {items.slice(0, limit).map((item) => (
          <li key={item.id}>
            <div className="flex items-baseline justify-between gap-3">
              {item.onSelect ? (
                <button
                  type="button"
                  onClick={item.onSelect}
                  title={`Show only ${item.label}`}
                  className={cx(
                    "min-w-0 truncate rounded-sm text-left font-mono text-[13px] text-slate-200 hover:text-cyan-300",
                    SOC_CONTROL_CLASSES.focus
                  )}
                >
                  {item.label}
                </button>
              ) : (
                <span className="min-w-0 truncate font-mono text-[13px] text-slate-200" title={item.label}>
                  {item.label}
                </span>
              )}
              <span className="shrink-0 text-xs tabular-nums text-slate-500">
                {item.count.toLocaleString("en-US")}
              </span>
            </div>
            <div aria-hidden="true" className="mt-1.5 h-1 rounded-full bg-slate-800">
              <div
                className="h-1 rounded-full bg-cyan-500"
                style={{ width: `${Math.max((item.count / max) * 100, 2)}%` }}
              />
            </div>
            {item.detail && <div className="mt-1 text-xs leading-5 text-slate-500">{item.detail}</div>}
          </li>
        ))}
      </ol>
    </section>
  );
}
