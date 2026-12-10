"use client";

import { useState, type ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

type EnterpriseDisclosureProps = {
  title: string;
  description?: string;
  icon?: ReactNode;
  children: ReactNode;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
};

/**
 * A section that starts closed and opens in place. Use it for secondary
 * detail that most analysts do not need on every visit.
 */
export default function EnterpriseDisclosure({
  title,
  description,
  icon,
  children,
  open = false,
  onOpenChange,
}: EnterpriseDisclosureProps) {
  const [isOpen, setIsOpen] = useState(open);

  return (
    <details
      open={isOpen}
      onToggle={(event) => {
        const next = event.currentTarget.open;
        setIsOpen(next);
        onOpenChange?.(next);
      }}
      className={cx(SOC_CONTROL_CLASSES.section, "min-w-0 overflow-hidden")}
    >
      <summary
        className={cx(
          "cursor-pointer list-none px-5 py-4 hover:bg-slate-800/40 [&::-webkit-details-marker]:hidden",
          SOC_CONTROL_CLASSES.focus
        )}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-base font-semibold tracking-tight text-slate-100">
              {icon && <span className="text-slate-400">{icon}</span>}
              <span>{title}</span>
            </div>
            {description && (
              <p className="mt-0.5 text-sm leading-5 text-slate-400">{description}</p>
            )}
          </div>
          <ChevronDown
            aria-hidden="true"
            className={cx(
              "mt-1 h-4 w-4 shrink-0 text-slate-400 transition-transform",
              isOpen && "rotate-180"
            )}
          />
        </div>
      </summary>
      <div className="border-t border-slate-800 p-5">{children}</div>
    </details>
  );
}
