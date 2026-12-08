"use client";

import { useEffect, useState } from "react";
import { Moon, Sun } from "lucide-react";
import { SOC_THEME_CHANGE_EVENT, applyTheme, readTheme, type SocTheme } from "@/lib/theme";
import { EnterpriseIconButton } from "./enterprise";

export default function ThemeToggle({ className }: { className?: string }) {
  const [theme, setTheme] = useState<SocTheme>("dark");

  useEffect(() => {
    const sync = () => setTheme(readTheme());
    const timer = window.setTimeout(sync, 0);
    // The command palette can switch the theme too.
    window.addEventListener(SOC_THEME_CHANGE_EVENT, sync);

    return () => {
      window.clearTimeout(timer);
      window.removeEventListener(SOC_THEME_CHANGE_EVENT, sync);
    };
  }, []);

  const next: SocTheme = theme === "dark" ? "light" : "dark";

  return (
    <EnterpriseIconButton
      icon={theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
      label={`Switch to ${next} theme`}
      onClick={() => {
        applyTheme(next);
        setTheme(next);
      }}
      tone="ghost"
      size="sm"
      className={className}
    />
  );
}
