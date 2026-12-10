export type SocTheme = "dark" | "light";

export const SOC_THEME_STORAGE_KEY = "ai-soc-theme";
export const SOC_DEFAULT_THEME: SocTheme = "dark";

/**
 * Runs inline in <head> before the first paint so a stored light preference
 * never flashes the dark default. Kept dependency-free on purpose.
 */
export const SOC_THEME_BOOTSTRAP_SCRIPT = `(function(){try{var t=localStorage.getItem("${SOC_THEME_STORAGE_KEY}");if(t==="light"||t==="dark")document.documentElement.setAttribute("data-theme",t)}catch(e){}})()`;

export function readTheme(): SocTheme {
  if (typeof document === "undefined") return SOC_DEFAULT_THEME;
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}

export const SOC_THEME_CHANGE_EVENT = "ai-soc-theme-change";

export function applyTheme(theme: SocTheme) {
  document.documentElement.setAttribute("data-theme", theme);
  window.dispatchEvent(new Event(SOC_THEME_CHANGE_EVENT));

  try {
    window.localStorage.setItem(SOC_THEME_STORAGE_KEY, theme);
  } catch {
    // Storage can be unavailable (private mode); the choice then lasts for this page only.
  }
}
