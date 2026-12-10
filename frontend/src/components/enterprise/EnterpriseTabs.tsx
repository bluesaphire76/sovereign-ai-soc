"use client";

import { useRef, type KeyboardEvent, type ReactNode } from "react";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

export type EnterpriseTabItem = {
  id: string;
  label: string;
  count?: number | null;
  icon?: ReactNode;
};

type EnterpriseTabsProps = {
  items: readonly EnterpriseTabItem[];
  value: string;
  onChange: (id: string) => void;
  label: string;
  idPrefix: string;
  className?: string;
};

export function enterpriseTabId(idPrefix: string, id: string) {
  return `${idPrefix}-tab-${id}`;
}

export function enterpriseTabPanelId(idPrefix: string, id: string) {
  return `${idPrefix}-panel-${id}`;
}

/**
 * Accessible tab list (WAI-ARIA tabs pattern, automatic activation).
 * The page renders the matching panel with EnterpriseTabPanel.
 */
export default function EnterpriseTabs({
  items,
  value,
  onChange,
  label,
  idPrefix,
  className,
}: EnterpriseTabsProps) {
  const buttonsRef = useRef<Array<HTMLButtonElement | null>>([]);

  function focusAndSelect(index: number) {
    const item = items[(index + items.length) % items.length];
    if (!item) return;
    onChange(item.id);
    buttonsRef.current[(index + items.length) % items.length]?.focus();
  }

  function onKeyDown(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    if (event.key === "ArrowRight") {
      event.preventDefault();
      focusAndSelect(index + 1);
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      focusAndSelect(index - 1);
    } else if (event.key === "Home") {
      event.preventDefault();
      focusAndSelect(0);
    } else if (event.key === "End") {
      event.preventDefault();
      focusAndSelect(items.length - 1);
    }
  }

  return (
    <div
      role="tablist"
      aria-label={label}
      className={cx("flex gap-1 overflow-x-auto border-b border-slate-800", className)}
    >
      {items.map((item, index) => {
        const selected = item.id === value;

        return (
          <button
            key={item.id}
            ref={(element) => {
              buttonsRef.current[index] = element;
            }}
            type="button"
            role="tab"
            id={enterpriseTabId(idPrefix, item.id)}
            aria-selected={selected}
            aria-controls={enterpriseTabPanelId(idPrefix, item.id)}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(item.id)}
            onKeyDown={(event) => onKeyDown(event, index)}
            className={cx(
              "-mb-px flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2.5 text-sm font-medium transition",
              SOC_CONTROL_CLASSES.focus,
              selected
                ? "border-cyan-500 text-slate-100"
                : "border-transparent text-slate-400 hover:text-slate-100"
            )}
          >
            {item.icon}
            {item.label}
            {typeof item.count === "number" && item.count > 0 ? (
              <span
                className={cx(
                  "rounded-full px-1.5 py-px text-[11px] font-medium tabular-nums",
                  selected ? "bg-slate-700 text-slate-100" : "bg-slate-800 text-slate-400"
                )}
              >
                {item.count}
              </span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

export function EnterpriseTabPanel({
  idPrefix,
  id,
  children,
  className,
}: {
  idPrefix: string;
  id: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      role="tabpanel"
      id={enterpriseTabPanelId(idPrefix, id)}
      aria-labelledby={enterpriseTabId(idPrefix, id)}
      tabIndex={0}
      className={cx("rounded-sm", SOC_CONTROL_CLASSES.focus, className)}
    >
      {children}
    </div>
  );
}
