"use client";

import { ChevronLeft, ChevronRight } from "lucide-react";
import { cx } from "@/lib/semantic-styles";
import EnterpriseButton from "./EnterpriseButton";

type EnterprisePaginationProps = {
  page: number;
  totalPages: number;
  total: number;
  /** Singular name of the records, for example "incident". */
  noun: string;
  onChange: (page: number) => void;
  disabled?: boolean;
  className?: string;
};

/** Record count on the left, previous and next on the right. */
export default function EnterprisePagination({
  page,
  totalPages,
  total,
  noun,
  onChange,
  disabled = false,
  className,
}: EnterprisePaginationProps) {
  const lastPage = Math.max(totalPages, 1);

  return (
    <div
      className={cx(
        "flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 px-5 py-3 text-sm text-slate-400",
        className
      )}
    >
      <span>
        {total.toLocaleString("en-US")} {total === 1 ? noun : `${noun}s`}
      </span>

      {lastPage > 1 && (
        <nav aria-label={`Pages of ${noun}s`} className="flex items-center gap-2">
          <EnterpriseButton
            onClick={() => onChange(page - 1)}
            disabled={disabled || page <= 1}
            size="xs"
            icon={<ChevronLeft aria-hidden="true" className="h-3.5 w-3.5" />}
          >
            Previous
          </EnterpriseButton>
          <span aria-current="page" className="px-1 tabular-nums">
            Page {page} of {lastPage}
          </span>
          <EnterpriseButton
            onClick={() => onChange(page + 1)}
            disabled={disabled || page >= lastPage}
            size="xs"
            icon={<ChevronRight aria-hidden="true" className="h-3.5 w-3.5" />}
            iconPosition="end"
          >
            Next
          </EnterpriseButton>
        </nav>
      )}
    </div>
  );
}
