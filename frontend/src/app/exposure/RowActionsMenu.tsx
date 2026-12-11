"use client";

import { useEffect, useId, useRef, useState, type KeyboardEvent } from "react";
import { MoreHorizontal } from "lucide-react";
import { EnterpriseIconButton, type EnterpriseMenuItem } from "@/components/enterprise";

type Anchor = { top?: number; bottom?: number; right: number };

/** Room the menu needs below its button before it opens upwards instead. */
const SPACE_NEEDED_BELOW = 180;

/**
 * The actions of one table row behind a "more" button. The menu is placed
 * with fixed coordinates, so the scrolling table around it cannot clip it.
 * It closes after a choice, on a click outside it, on Escape and on scroll.
 */
export default function RowActionsMenu({
  label,
  items,
  disabled = false,
}: {
  label: string;
  items: EnterpriseMenuItem[];
  disabled?: boolean;
}) {
  const [anchor, setAnchor] = useState<Anchor | null>(null);
  const triggerRef = useRef<HTMLElement | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuId = useId();
  const open = anchor !== null;

  useEffect(() => {
    if (!open) return;

    function onPointerDown(event: PointerEvent) {
      const target = event.target as Node;
      if (menuRef.current?.contains(target) || triggerRef.current?.contains(target)) return;
      setAnchor(null);
    }

    function onEscape(event: globalThis.KeyboardEvent) {
      if (event.key !== "Escape") return;
      setAnchor(null);
      triggerRef.current?.focus();
    }

    function close() {
      setAnchor(null);
    }

    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onEscape);
    window.addEventListener("resize", close);
    window.addEventListener("scroll", close, true);
    menuRef.current?.querySelector<HTMLButtonElement>("button:enabled")?.focus({ preventScroll: true });

    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onEscape);
      window.removeEventListener("resize", close);
      window.removeEventListener("scroll", close, true);
    };
  }, [open]);

  function toggle(element: HTMLElement) {
    if (open) {
      setAnchor(null);
      return;
    }

    triggerRef.current = element;
    const rect = element.getBoundingClientRect();
    const right = Math.max(window.innerWidth - rect.right, 8);

    setAnchor(
      window.innerHeight - rect.bottom < SPACE_NEEDED_BELOW
        ? { bottom: window.innerHeight - rect.top + 4, right }
        : { top: rect.bottom + 4, right }
    );
  }

  function choose(item: EnterpriseMenuItem) {
    setAnchor(null);
    triggerRef.current?.focus();
    item.onSelect();
  }

  function onMenuKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;

    event.preventDefault();
    const buttons = Array.from(
      menuRef.current?.querySelectorAll<HTMLButtonElement>("button:enabled") ?? []
    );
    if (buttons.length === 0) return;

    const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
    const next = event.key === "ArrowDown" ? index + 1 : index - 1;
    buttons[(next + buttons.length) % buttons.length]?.focus();
  }

  return (
    <>
      <EnterpriseIconButton
        icon={<MoreHorizontal aria-hidden="true" className="h-4 w-4" />}
        label={label}
        title={label}
        tooltip=""
        tone="ghost"
        size="xs"
        disabled={disabled || items.length === 0}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        onClick={(event) => toggle(event.currentTarget)}
      />
      {anchor && (
        <div
          ref={menuRef}
          id={menuId}
          role="menu"
          aria-label={label}
          onKeyDown={onMenuKeyDown}
          style={{ top: anchor.top, bottom: anchor.bottom, right: anchor.right }}
          className="fixed z-40 w-60 rounded-lg border border-slate-700 bg-slate-900 p-1 text-left shadow-lg shadow-black/20"
        >
          {items.map((item) => (
            <button
              key={item.label}
              type="button"
              role="menuitem"
              disabled={item.disabled}
              onClick={() => choose(item)}
              className="block w-full rounded-md px-2.5 py-1.5 text-left hover:bg-slate-800 focus-visible:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:bg-transparent"
            >
              <span className="block text-sm text-slate-200">{item.label}</span>
              {item.hint && (
                <span className="mt-0.5 block text-xs leading-4 text-slate-500">{item.hint}</span>
              )}
            </button>
          ))}
        </div>
      )}
    </>
  );
}
