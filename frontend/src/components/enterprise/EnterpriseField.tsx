import type { ReactNode } from "react";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

/** Classes for text inputs, selects and text areas inside forms and dialogs. */
export const ENTERPRISE_FIELD_CLASS = cx(
  SOC_CONTROL_CLASSES.input,
  SOC_CONTROL_CLASSES.focus,
  "w-full px-3 py-2 text-sm placeholder:text-slate-600"
);

type EnterpriseFieldProps = {
  label: string;
  hint?: string;
  children: ReactNode;
  className?: string;
};

/** A label above one form control, with an optional line of help below it. */
export default function EnterpriseField({ label, hint, children, className }: EnterpriseFieldProps) {
  return (
    <label className={cx("block min-w-0", className)}>
      <span className="mb-1.5 block text-sm font-medium text-slate-300">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs leading-5 text-slate-500">{hint}</span>}
    </label>
  );
}
