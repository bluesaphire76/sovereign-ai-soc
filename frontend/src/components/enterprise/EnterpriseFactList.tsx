import type { ReactNode } from "react";
import { cx } from "@/lib/semantic-styles";

export type EnterpriseFact = { label: string; value: ReactNode; mono?: boolean };

/** Label and value pairs, one per row, for the key facts of a record. */
export default function EnterpriseFactList({ facts }: { facts: EnterpriseFact[] }) {
  return (
    <dl className="divide-y divide-slate-800">
      {facts.map((fact) => (
        <div
          key={fact.label}
          className="grid grid-cols-[8.5rem_minmax(0,1fr)] gap-3 py-2 first:pt-0 last:pb-0"
        >
          <dt className="text-sm text-slate-500">{fact.label}</dt>
          <dd
            className={cx(
              "min-w-0 break-words text-sm text-slate-200",
              fact.mono && "font-mono text-[13px]"
            )}
          >
            {fact.value}
          </dd>
        </div>
      ))}
    </dl>
  );
}
