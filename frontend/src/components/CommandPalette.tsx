"use client";

import { useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, Briefcase, CornerDownLeft, ExternalLink, Search, ShieldAlert, SunMoon } from "lucide-react";
import { resolveNavigationHref, type NavigationSection } from "@/lib/navigation";
import { applyTheme, readTheme } from "@/lib/theme";
import { cx } from "@/lib/semantic-styles";

type PaletteEntry = {
  id: string;
  label: string;
  hint: string;
  icon: "page" | "external" | "incident" | "case" | "theme";
  run: () => void;
};

const ICONS = {
  page: ArrowRight,
  external: ExternalLink,
  incident: ShieldAlert,
  case: Briefcase,
  theme: SunMoon,
};

/** "1042", "#1042", "inc 1042", "incident-1042", "case 12" → a direct jump. */
function idJumps(query: string, go: (href: string) => void): PaletteEntry[] {
  const text = query.trim().toLowerCase();
  const incident = text.match(/^(?:inc(?:ident)?[\s#-]*)?#?(\d{1,9})$/);
  const caseMatch = text.match(/^case[\s#-]*(\d{1,9})$/);
  const entries: PaletteEntry[] = [];

  if (caseMatch) {
    const id = caseMatch[1];
    entries.push({ id: `case-${id}`, label: `Open case #${id}`, hint: "Case", icon: "case", run: () => go(`/cases/${id}`) });
  } else if (incident) {
    const id = incident[1];
    entries.push({ id: `incident-${id}`, label: `Open incident #${id}`, hint: "Incident", icon: "incident", run: () => go(`/incidents/${id}`) });
    if (/^#?\d+$/.test(text)) {
      entries.push({ id: `case-${id}`, label: `Open case #${id}`, hint: "Case", icon: "case", run: () => go(`/cases/${id}`) });
    }
  }

  return entries;
}

export default function CommandPalette({
  open,
  onClose,
  sections,
}: {
  open: boolean;
  onClose: () => void;
  sections: readonly NavigationSection[];
}) {
  const router = useRouter();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);

  useLayoutEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open && !dialog.open) {
      dialog.showModal();
      inputRef.current?.focus();
    }
    if (!open && dialog.open) dialog.close();

    return () => {
      if (dialog.open) dialog.close();
    };
  }, [open]);

  function close() {
    setQuery("");
    setCursor(0);
    onClose();
  }

  const entries = useMemo(() => {
    const go = (href: string) => {
      close();
      router.push(href);
    };

    const pages: PaletteEntry[] = sections.flatMap((section) =>
      section.items.map((item) => {
        const href = resolveNavigationHref(item);
        const label = item.label === section.label ? item.label : `${section.label} · ${item.label}`;

        return {
          id: `page-${item.href}`,
          label,
          hint: `${section.label} ${item.label} ${item.keywords ?? ""}`,
          icon: item.external ? ("external" as const) : ("page" as const),
          run: item.external
            ? () => {
                close();
                window.open(href, "_blank", "noreferrer");
              }
            : () => go(href),
        };
      })
    );

    const theme: PaletteEntry = {
      id: "theme",
      label: readTheme() === "dark" ? "Switch to light theme" : "Switch to dark theme",
      hint: "theme appearance dark light mode",
      icon: "theme",
      run: () => {
        applyTheme(readTheme() === "dark" ? "light" : "dark");
        close();
      },
    };

    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const matches = (entry: PaletteEntry) =>
      terms.every((term) => `${entry.label} ${entry.hint}`.toLowerCase().includes(term));

    return [...idJumps(query, go), ...[...pages, theme].filter(matches)];
    // close/router are stable for the palette's lifetime; recompute on input only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query, sections, open]);

  const active = Math.min(cursor, Math.max(entries.length - 1, 0));

  function onKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setCursor((active + 1) % Math.max(entries.length, 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setCursor((active - 1 + entries.length) % Math.max(entries.length, 1));
    } else if (event.key === "Enter") {
      event.preventDefault();
      entries[active]?.run();
    }
  }

  return (
    <dialog
      ref={dialogRef}
      aria-label="Search and jump to"
      onCancel={(event) => {
        event.preventDefault();
        close();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) close();
      }}
      className="mx-auto mt-[12vh] w-[min(36rem,calc(100vw-2rem))] overflow-hidden rounded-xl border border-slate-700 bg-slate-900 p-0 text-slate-100 shadow-2xl backdrop:bg-black/50"
    >
      <div className="flex items-center gap-2.5 border-b border-slate-800 px-4">
        <Search aria-hidden="true" className="h-4 w-4 shrink-0 text-slate-500" />
        <input
          ref={inputRef}
          role="combobox"
          aria-expanded="true"
          aria-controls="command-palette-results"
          aria-activedescendant={entries[active] ? `command-${entries[active].id}` : undefined}
          aria-label="Search pages, or type an incident or case number"
          placeholder="Search pages, or type an incident or case number…"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setCursor(0);
          }}
          onKeyDown={onKeyDown}
          className="h-12 min-w-0 flex-1 bg-transparent text-sm text-slate-100 outline-none placeholder:text-slate-500 focus-visible:outline-none"
        />
        <kbd className="rounded border border-slate-700 px-1.5 font-mono text-[12px] text-slate-400">Esc</kbd>
      </div>

      {open && (
      <ul id="command-palette-results" role="listbox" className="max-h-80 overflow-y-auto p-2">
        {entries.map((entry, index) => {
          const Icon = ICONS[entry.icon];
          const selected = index === active;

          return (
            <li
              key={entry.id}
              id={`command-${entry.id}`}
              role="option"
              aria-selected={selected}
              onMouseEnter={() => setCursor(index)}
              onClick={entry.run}
              className={cx(
                "flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2 text-sm",
                selected ? "bg-slate-800 text-slate-100" : "text-slate-300"
              )}
            >
              <Icon aria-hidden="true" className="h-4 w-4 shrink-0 text-slate-500" />
              <span className="min-w-0 flex-1 truncate">{entry.label}</span>
              {selected && <CornerDownLeft aria-hidden="true" className="h-3.5 w-3.5 text-slate-500" />}
            </li>
          );
        })}

        {entries.length === 0 && (
          <li className="px-3 py-6 text-center text-sm text-slate-500">No matching page</li>
        )}
      </ul>
      )}
    </dialog>
  );
}
