"use client";

import type { ReactNode } from "react";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

/** A button that reads as a link, for "go to" actions inside a section. */
export default function EnterpriseTextButton({
  children,
  onClick,
}: {
  children: ReactNode;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cx(
        "rounded-sm text-sm font-medium text-cyan-400 hover:text-cyan-300",
        SOC_CONTROL_CLASSES.focus
      )}
    >
      {children}
    </button>
  );
}
