import type { ReactNode } from "react";
import { cx } from "@/lib/semantic-styles";
import AppNavigation from "./AppNavigation";
import SectionTabs from "./SectionTabs";

export type AppShellWidth = "standard" | "wide" | "dense";

type AppShellProps = {
  children: ReactNode;
  width?: AppShellWidth;
  gutter?: "standard" | "compact";
  padding?: "standard" | "compact";
  contentClassName?: string;
};

const widthClasses: Record<AppShellWidth, string> = {
  standard: "max-w-[1440px]",
  wide: "max-w-[1680px]",
  dense: "max-w-[1880px]",
};

export default function AppShell({
  children,
  width = "standard",
  gutter = "standard",
  padding = "standard",
  contentClassName,
}: AppShellProps) {
  return (
    <div className="ai-soc-shell min-h-screen bg-slate-950 text-slate-100">
      <a
        href="#soc-main"
        className="sr-only z-50 rounded-lg bg-slate-900 p-3 text-sm text-cyan-300 focus:not-sr-only focus:fixed focus:left-4 focus:top-4"
      >
        Skip to content
      </a>
      <AppNavigation />
      <div className="ai-soc-shell-workspace min-w-0">
        <main
          id="soc-main"
          tabIndex={-1}
          className={cx(
            "ai-soc-shell-content mx-auto w-full",
            widthClasses[width],
            gutter === "compact" ? "px-4 lg:px-6" : "px-4 lg:px-8",
            padding === "compact" ? "py-4" : "py-6",
            contentClassName
          )}
        >
          <SectionTabs />
          {children}
        </main>
      </div>
    </div>
  );
}
