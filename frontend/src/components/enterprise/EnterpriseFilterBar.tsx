import type { ReactNode } from "react";
import { cx } from "@/lib/semantic-styles";

type EnterpriseFilterBarProps = {
  /** Read by screen readers; the bar itself has no visible title. */
  label: string;
  children: ReactNode;
  className?: string;
};

/**
 * One row of search and filters above a list. Use EnterpriseSearchInput with
 * hideLabel and EnterpriseSelect with variant="inline" inside it.
 */
export default function EnterpriseFilterBar({ label, children, className }: EnterpriseFilterBarProps) {
  return (
    <div role="search" aria-label={label} className={cx("flex flex-wrap items-center gap-2", className)}>
      {children}
    </div>
  );
}
