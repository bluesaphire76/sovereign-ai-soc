"use client";

import { useEffect, useRef, type ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";
import { ENTERPRISE_BUTTON_TONE_CLASSES } from "./EnterpriseButton";

export type EnterpriseMenuItem = {
  label: string;
  hint?: string;
  onSelect: () => void;
  disabled?: boolean;
};

/**
 * A small drop-down of actions behind one button. It closes after a choice,
 * on a click outside it and on Escape.
 */
export default function EnterpriseMenu({
  label,
  icon,
  items,
  disabled = false,
}: {
  label: string;
  icon?: ReactNode;
  items: EnterpriseMenuItem[];
  disabled?: boolean;
}) {
  const menuRef = useRef<HTMLDetailsElement>(null);

  useEffect(() => {
    function close(event: Event) {
      const menu = menuRef.current;
      if (!menu?.open) return;

      if (event instanceof KeyboardEvent) {
        if (event.key !== "Escape") return;
        menu.removeAttribute("open");
        menu.querySelector("summary")?.focus();
        return;
      }

      if (!menu.contains(event.target as Node)) menu.removeAttribute("open");
    }

    document.addEventListener("pointerdown", close);
    document.addEventListener("keydown", close);

    return () => {
      document.removeEventListener("pointerdown", close);
      document.removeEventListener("keydown", close);
    };
  }, []);

  function choose(item: EnterpriseMenuItem) {
    menuRef.current?.removeAttribute("open");
    item.onSelect();
  }

  return (
    <details ref={menuRef} className={cx("relative", disabled && "pointer-events-none opacity-60")}>
      <summary
        aria-disabled={disabled || undefined}
        className={cx(
          "inline-flex h-8 cursor-pointer list-none items-center gap-1.5 rounded-lg border px-2.5 text-xs font-medium [&::-webkit-details-marker]:hidden",
          ENTERPRISE_BUTTON_TONE_CLASSES.secondary,
          SOC_CONTROL_CLASSES.focus
        )}
      >
        {icon}
        {label}
        <ChevronDown aria-hidden="true" className="h-3.5 w-3.5" />
      </summary>
      <div className="absolute right-0 z-30 mt-1 w-64 rounded-lg border border-slate-700 bg-slate-900 p-1 shadow-lg shadow-black/20">
        {items.map((item) => (
          <button
            key={item.label}
            type="button"
            disabled={item.disabled}
            onClick={() => choose(item)}
            className="block w-full rounded-md px-2.5 py-1.5 text-left hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-transparent"
          >
            <span className="block text-sm text-slate-200">{item.label}</span>
            {item.hint && (
              <span className="mt-0.5 block text-xs leading-4 text-slate-500">{item.hint}</span>
            )}
          </button>
        ))}
      </div>
    </details>
  );
}
