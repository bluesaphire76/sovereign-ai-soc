"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ExternalLink } from "lucide-react";
import {
  findActiveSection,
  getNavigationSections,
  isNavigationItemActive,
  resolveNavigationHref,
} from "@/lib/navigation";
import { getStoredUser } from "@/lib/auth";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

/**
 * Pages that share a section (for example Cases list and board) appear as
 * tabs above the page content instead of separate sidebar entries.
 */
export default function SectionTabs() {
  const pathname = usePathname();
  const [role, setRole] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setRole(getStoredUser()?.role ?? null), 0);
    return () => window.clearTimeout(timer);
  }, []);

  const section = useMemo(
    () => findActiveSection(getNavigationSections(role), pathname),
    [role, pathname]
  );

  if (!section || section.items.length < 2) return null;

  return (
    <div
      role="navigation"
      aria-label={`${section.label} pages`}
      className="mb-5 flex gap-1 overflow-x-auto border-b border-slate-800"
    >
      {section.items.map((item) => {
        const active = isNavigationItemActive(pathname, item);

        return (
          <Link
            key={item.href}
            href={resolveNavigationHref(item)}
            target={item.external ? "_blank" : undefined}
            rel={item.external ? "noreferrer" : undefined}
            aria-current={active ? "page" : undefined}
            className={cx(
              "-mb-px flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2.5 text-sm font-medium transition",
              SOC_CONTROL_CLASSES.focus,
              active
                ? "border-cyan-500 text-slate-100"
                : "border-transparent text-slate-400 hover:text-slate-100"
            )}
          >
            {item.label}
            {item.external && <ExternalLink aria-label="Opens in a new tab" className="h-3.5 w-3.5" />}
          </Link>
        );
      })}
    </div>
  );
}
