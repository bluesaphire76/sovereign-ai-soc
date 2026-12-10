const LABEL_ACRONYMS = new Set([
  "ai", "api", "cis", "dns", "http", "id", "ids", "ip", "llm", "mitre",
  "sca", "sla", "soc", "ssh", "tls", "ui", "url",
]);

/** "SINGLE_HOST_PATTERN" becomes "Single host pattern"; acronyms stay upper case. */
export function humanizeLabel(value: string | null | undefined, fallback = "-") {
  const text = (value ?? "").replaceAll("_", " ").trim();
  if (!text) return fallback;

  return text
    .toLowerCase()
    .split(/\s+/)
    .map((word, index) => {
      if (LABEL_ACRONYMS.has(word)) return word.toUpperCase();
      return index === 0 ? word.charAt(0).toUpperCase() + word.slice(1) : word;
    })
    .join(" ");
}

/** "5 min ago", "3 h ago", "4 days ago"; empty when there is no valid date. */
export function relativeTime(value: string | null | undefined) {
  if (!value) return "";

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";

  const minutes = Math.max(Math.round((Date.now() - date.getTime()) / 60_000), 0);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;

  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} h ago`;

  return `${Math.round(hours / 24)} days ago`;
}

/** "10.12.2026, 09:31" in the SOC time zone. */
export function formatDateTime(value: string | null | undefined, fallback = "-") {
  if (!value) return fallback;

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;

  return date.toLocaleString("it-CH", {
    timeZone: "Europe/Zurich",
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
