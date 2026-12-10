"use client";

import { useId } from "react";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

export type EnterpriseSelectOption = {
  label: string;
  value: string;
};

type EnterpriseSelectProps = {
  label: string;
  value: string;
  options: readonly EnterpriseSelectOption[];
  onChange: (value: string) => void;
  disabled?: boolean;
  /** "inline" puts the label inside the control, for filter bars. */
  variant?: "stacked" | "inline";
  className?: string;
};

export default function EnterpriseSelect({
  label,
  value,
  options,
  onChange,
  disabled = false,
  variant = "stacked",
  className,
}: EnterpriseSelectProps) {
  const selectId = useId();

  if (variant === "inline") {
    return (
      <label
        htmlFor={selectId}
        className={cx(
          "inline-flex h-9 min-w-0 items-center rounded-lg border border-slate-700 bg-slate-950 pl-3 text-sm transition focus-within:border-cyan-500 focus-within:ring-2 focus-within:ring-cyan-400/30",
          disabled && "opacity-60",
          className
        )}
      >
        <span className="shrink-0 text-slate-500">{label}</span>
        <select
          id={selectId}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          disabled={disabled}
          className="h-full min-w-0 flex-1 cursor-pointer rounded-lg bg-slate-950 pl-1.5 pr-2 text-slate-100 outline-none disabled:cursor-not-allowed"
        >
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      </label>
    );
  }

  return (
    <label htmlFor={selectId} className={cx("block", className)}>
      <span className="mb-1 block text-[11px] font-medium text-slate-500">
        {label}
      </span>
      <select
        id={selectId}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        disabled={disabled}
        className={cx(
          SOC_CONTROL_CLASSES.input,
          SOC_CONTROL_CLASSES.focus,
          "h-8 w-full px-2 text-xs"
        )}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </label>
  );
}
