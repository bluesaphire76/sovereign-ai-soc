"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Bot,
  Briefcase,
  HeartPulse,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  ScanSearch,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Workflow,
  X,
  type LucideIcon,
} from "lucide-react";
import {
  findActiveSection,
  getNavigationSections,
  sectionHref,
  type NavigationIcon,
  type NavigationSection,
} from "@/lib/navigation";
import { SOC_CONTROL_CLASSES, SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import { getJson } from "@/lib/api";
import { SOAR_ACTIVITY_CHANGED, type SoarSummary } from "@/lib/soar";
import {
  clearAuthSession,
  fetchCurrentUser,
  getStoredUser,
  type AuthUser,
} from "@/lib/auth";
import { EnterpriseIconButton } from "./enterprise";
import CommandPalette from "./CommandPalette";
import ThemeToggle from "./ThemeToggle";

const NAVIGATION_ICONS: Record<NavigationIcon, LucideIcon> = {
  activity: Activity,
  bot: Bot,
  briefcase: Briefcase,
  dashboard: LayoutDashboard,
  health: HeartPulse,
  radar: Radar,
  "scan-search": ScanSearch,
  settings: Settings,
  "shield-alert": ShieldAlert,
  workflow: Workflow,
};

const SOAR_REFRESH_MS = 60_000;

/** What waits for this administrator in SOAR; other roles have nothing to validate. */
function useSoarAttention(role: string | null) {
  const [count, setCount] = useState(0);

  useEffect(() => {
    if (role !== "ADMIN") return;

    let active = true;
    const refresh = () => {
      getJson<SoarSummary>("/soar/summary")
        .then((summary) => {
          if (active) setCount(summary.attention_count);
        })
        .catch(() => {
          // The badge is a hint: the SOAR page reports its own errors.
        });
    };

    refresh();
    const interval = window.setInterval(refresh, SOAR_REFRESH_MS);
    window.addEventListener(SOAR_ACTIVITY_CHANGED, refresh);

    return () => {
      active = false;
      window.clearInterval(interval);
      window.removeEventListener(SOAR_ACTIVITY_CHANGED, refresh);
    };
  }, [role]);

  return role === "ADMIN" ? count : 0;
}

function SectionLink({
  section,
  active,
  attention = 0,
  onNavigate,
}: {
  section: NavigationSection;
  active: boolean;
  attention?: number;
  onNavigate: () => void;
}) {
  const Icon = NAVIGATION_ICONS[section.icon];

  return (
    <Link
      href={sectionHref(section)}
      aria-current={active ? "page" : undefined}
      onClick={onNavigate}
      className={cx(
        "flex h-9 min-w-0 items-center gap-2.5 rounded-lg px-2.5 text-sm font-medium transition",
        SOC_CONTROL_CLASSES.focus,
        active
          ? "bg-slate-800/70 text-slate-100"
          : "text-slate-400 hover:bg-slate-800/40 hover:text-slate-100"
      )}
    >
      <Icon
        aria-hidden="true"
        className={cx("h-[18px] w-[18px] shrink-0", active && "text-cyan-400")}
        strokeWidth={1.8}
      />
      <span className="min-w-0 flex-1 truncate">{section.label}</span>
      {attention > 0 && (
        <span
          className={cx(
            "shrink-0 rounded-full border px-1.5 text-xs font-semibold tabular-nums",
            SOC_TONE_CLASSES.warning.badge
          )}
        >
          {attention > 99 ? "99+" : attention}
          <span className="sr-only"> to validate</span>
        </span>
      )}
    </Link>
  );
}

function initials(user: AuthUser) {
  const source = (user.display_name || user.username || "?").trim();
  const parts = source.split(/\s+/).filter(Boolean);
  const letters = parts.length > 1 ? `${parts[0][0]}${parts[1][0]}` : source.slice(0, 2);
  return letters.toUpperCase();
}

export default function AppNavigation() {
  const pathname = usePathname();
  const [user, setUser] = useState<AuthUser | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const toggleRef = useRef<HTMLButtonElement | null>(null);
  const sections = useMemo(() => getNavigationSections(user?.role ?? null), [user?.role]);
  const activeSection = findActiveSection(sections, pathname);
  const soarAttention = useSoarAttention(user?.role ?? null);
  const primary = sections.filter((section) => section.area === "primary");
  const system = sections.filter((section) => section.area === "system");

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setUser(getStoredUser());

      fetchCurrentUser()
        .then((current) => setUser(current))
        .catch(() => {
          // authFetch handles expired or invalid sessions globally.
        });
    }, 0);

    return () => window.clearTimeout(timer);
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => setMobileOpen(false), 0);
    return () => window.clearTimeout(timer);
  }, [pathname]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen(true);
      }
    }

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  async function handleLogout() {
    await clearAuthSession();
    window.location.href = "/login";
  }

  return (
    <nav
      aria-label="Primary navigation"
      onKeyDown={(event) => {
        if (event.key === "Escape" && mobileOpen) {
          setMobileOpen(false);
          toggleRef.current?.focus();
        }
      }}
      className="ai-soc-sidebar border-b border-slate-800 bg-slate-950 xl:fixed xl:inset-y-0 xl:left-0 xl:z-40 xl:w-60 xl:border-b-0 xl:border-r"
    >
      <div className="flex min-w-0 flex-col xl:h-full">
        <div className="flex min-w-0 items-center gap-2.5 px-4 py-3 xl:pb-2 xl:pt-5">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-cyan-500 text-slate-950">
            <Shield aria-hidden="true" className="h-4 w-4" strokeWidth={2.2} />
          </div>

          <div className="min-w-0 flex-1 truncate text-sm font-semibold tracking-tight text-slate-100">
            Sovereign SOC
          </div>

          <EnterpriseIconButton
            icon={<Search className="h-4 w-4" />}
            label="Search"
            onClick={() => setPaletteOpen(true)}
            tone="ghost"
            size="sm"
            className="xl:hidden"
          />

          <EnterpriseIconButton
            icon={mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            label={mobileOpen ? "Close navigation" : "Open navigation"}
            aria-expanded={mobileOpen}
            aria-controls="ai-soc-navigation-menu"
            onClick={(event) => {
              toggleRef.current = event.currentTarget;
              setMobileOpen((value) => !value);
            }}
            tone="ghost"
            size="sm"
            className="xl:hidden"
          />
        </div>

        <div
          id="ai-soc-navigation-menu"
          className={cx(
            "min-h-0 flex-col border-t border-slate-800 xl:flex xl:flex-1 xl:border-t-0",
            mobileOpen ? "flex" : "hidden"
          )}
        >
          <div className="px-3 pt-3 xl:pt-2">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className={cx(
                "hidden h-9 w-full items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-2.5 text-sm text-slate-500 transition hover:border-slate-700 xl:flex",
                SOC_CONTROL_CLASSES.focus
              )}
            >
              <Search aria-hidden="true" className="h-4 w-4 shrink-0" strokeWidth={1.8} />
              <span className="flex-1 text-left">Search…</span>
              <kbd className="rounded border border-slate-700 px-1.5 font-mono text-[12px] text-slate-400">
                Ctrl K
              </kbd>
            </button>
          </div>

          <div className="min-h-0 space-y-5 overflow-y-auto px-3 py-4 xl:flex-1">
            <div className="grid gap-0.5 sm:grid-cols-2 xl:grid-cols-1">
              {primary.map((section) => (
                <SectionLink
                  key={section.id}
                  section={section}
                  active={activeSection?.id === section.id}
                  attention={section.id === "soar" ? soarAttention : 0}
                  onNavigate={() => setMobileOpen(false)}
                />
              ))}
            </div>

            {system.length > 0 && (
              <div role="group" aria-labelledby="nav-system">
                <h2 id="nav-system" className="mb-1 px-2.5 text-xs font-medium text-slate-500">
                  System
                </h2>
                <div className="grid gap-0.5 sm:grid-cols-2 xl:grid-cols-1">
                  {system.map((section) => (
                    <SectionLink
                      key={section.id}
                      section={section}
                      active={activeSection?.id === section.id}
                      onNavigate={() => setMobileOpen(false)}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="flex min-w-0 items-center gap-2 border-t border-slate-800 px-3 py-3">
            {user && (
              <div className="flex min-w-0 flex-1 items-center gap-2.5 px-1">
                <div
                  aria-hidden="true"
                  className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-slate-800 text-xs font-semibold text-slate-200"
                >
                  {initials(user)}
                </div>
                <div className="min-w-0">
                  <div className="truncate text-sm font-medium text-slate-200">
                    {user.display_name || user.username}
                  </div>
                  <div className="text-xs capitalize text-slate-500">{user.role.toLowerCase()}</div>
                </div>
              </div>
            )}

            <ThemeToggle />

            <EnterpriseIconButton
              icon={<LogOut className="h-4 w-4" />}
              label="Log out"
              onClick={handleLogout}
              tone="ghost"
              size="sm"
            />
          </div>
        </div>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        sections={sections}
      />
    </nav>
  );
}
