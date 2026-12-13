import { formatDateTime } from "@/lib/format";
import type { SocTone } from "@/lib/semantic-styles";
import type {
  AssetSource,
  Criticality,
  ExposureFinding,
  ExposureSchedule,
  FeedName,
  FindingStatus,
  RiskBand,
  ScanProfile,
  ScanStatus,
} from "./types";

export const RISK_BANDS: readonly RiskBand[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
export const CRITICALITY_VALUES: readonly Criticality[] = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
export const ACTIVE_SCAN_STATUSES: ReadonlySet<ScanStatus> = new Set([
  "QUEUED",
  "RUNNING",
  "CANCEL_REQUESTED",
]);
export const FEED_NAMES: readonly FeedName[] = ["kev", "epss", "nvd"];

export const FEED_LABELS: Record<FeedName, { label: string; description: string }> = {
  kev: { label: "CISA KEV", description: "Vulnerabilities known to be exploited" },
  epss: { label: "EPSS", description: "Probability of exploitation in the next 30 days" },
  nvd: { label: "NVD", description: "CVE scores and affected version ranges" },
};

export const PROFILE_LABELS: Record<ScanProfile, { label: string; description: string; detail: string }> = {
  standard: {
    label: "Standard",
    description: "Standard: discovery, open ports, services, OS",
    detail: "The 1000 most common TCP ports, service versions and operating system.",
  },
  full_tcp: {
    label: "Full TCP ports",
    description: "Full TCP ports: all 65535 ports, services, OS",
    detail:
      "Every TCP port, so management interfaces on uncommon ports (Proxmox 8006, Docker 2375, Redis 6379...) are found too. Slower than the standard profile.",
  },
  config_audit: {
    label: "Configuration audit",
    description: "Configuration audit: safe nmap scripts on known services",
    detail:
      "Standard ports, management ports and the ports already known, with nmap scripts of the safe category: TLS certificates, SMBv1 and signing, SSH algorithms, VNC and RDP authentication, anonymous FTP, NFS and rsync shares, Redis.",
  },
  udp: {
    label: "UDP essentials",
    description: "UDP essentials: SNMP, IPMI, NTP, TFTP, SSDP",
    detail:
      "11 UDP ports (53, 69, 123, 137, 161, 500, 623, 1900, 5060, 5353, 11211). Asks SNMP with the default community 'public' and checks IPMI cipher zero.",
  },
  discovery: { label: "Discovery", description: "Discovery only", detail: "Live hosts only: no port is probed." },
};

export const WEEKDAYS = [
  "Monday",
  "Tuesday",
  "Wednesday",
  "Thursday",
  "Friday",
  "Saturday",
  "Sunday",
] as const;

const BAND_LABELS: Record<RiskBand, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
};

export function bandLabel(band: RiskBand | null | undefined) {
  return band ? BAND_LABELS[band] : "Unrated";
}

export function criticalityLabel(value: Criticality | null | undefined) {
  return value ? BAND_LABELS[value] : "-";
}

export function formatCount(value: number | null | undefined) {
  return (value ?? 0).toLocaleString("en-US");
}

/** EPSS is a probability between 0 and 1: "12.3%", "<0.1%" or "-". */
export function formatEpss(score: number | null | undefined) {
  if (score === null || score === undefined || Number.isNaN(score)) return "-";

  const percent = score * 100;
  if (percent > 0 && percent < 0.1) return "<0.1%";
  if (percent >= 10) return `${Math.round(percent)}%`;

  return `${percent.toFixed(1).replace(/\.0$/, "")}%`;
}

/** "Top 3% of all CVEs" from an EPSS percentile between 0 and 1. */
export function epssPercentileLabel(percentile: number | null | undefined) {
  if (percentile === null || percentile === undefined || Number.isNaN(percentile)) return null;

  const top = Math.max((1 - percentile) * 100, 0);
  if (top < 1) return "Top 1% of all CVEs";

  return `Top ${Math.round(top)}% of all CVEs`;
}

export function formatCvss(score: number | null | undefined) {
  return typeof score === "number" ? score.toFixed(1) : "-";
}

/** Only the day, for KEV dates: "15.01.2027". */
export function formatDay(value: string | null | undefined, fallback = "-") {
  if (!value) return fallback;

  // KEV dates are plain days ("2027-01-15"): show them as they are, without a time zone shift.
  const plain = value.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (plain) return `${plain[3]}.${plain[2]}.${plain[1]}`;

  return formatDateTime(value, fallback).split(",")[0];
}

const ASSET_SOURCE_LABELS: Record<AssetSource, string> = {
  scan: "Scan",
  wazuh: "Wazuh",
  suricata: "Suricata",
};

export function assetSourceLabel(source: AssetSource | string) {
  return ASSET_SOURCE_LABELS[source as AssetSource] ?? source;
}

/** "Agent · confirmed", "Scan · version match" or "Check · observed". */
export function findingSourceLabel(finding: Pick<ExposureFinding, "source" | "confidence">) {
  const origin = finding.source === "wazuh" ? "Agent" : finding.source === "check" ? "Check" : "Scan";
  const confidence =
    finding.confidence === "confirmed"
      ? "confirmed"
      : finding.confidence === "observed"
        ? "observed"
        : finding.confidence === "version_match_distro"
          ? "distro package"
          : "version match";

  return `${origin} · ${confidence}`;
}

export function findingSourceHint(finding: Pick<ExposureFinding, "source" | "confidence">) {
  if (finding.source === "check") {
    return "Exposure or configuration check: the SOC scanner saw the condition on the network. It closes by itself when a later scan no longer sees it.";
  }
  if (finding.confidence === "confirmed") return "Reported by the Wazuh agent from the installed packages.";
  if (finding.confidence === "version_match_distro") {
    return "Distribution package: the fix is often backported without a version change. Likely patched; confirm with a Wazuh agent or the package changelog.";
  }
  return "The version seen on the network falls in an NVD range: confirm it on the host.";
}

const FINDING_STATUS_LABELS: Record<FindingStatus, string> = {
  OPEN: "Open",
  ACCEPTED: "Risk accepted",
  FALSE_POSITIVE: "False positive",
  FIXED: "Fixed",
};

export function findingStatusLabel(status: FindingStatus) {
  return FINDING_STATUS_LABELS[status] ?? status;
}

export function findingStatusTone(status: FindingStatus): SocTone {
  if (status === "OPEN") return "primary";
  if (status === "FIXED") return "success";
  if (status === "ACCEPTED") return "warning";
  return "neutral";
}

const SCAN_STATUS: Record<ScanStatus, { label: string; tone: SocTone }> = {
  QUEUED: { label: "Queued", tone: "neutral" },
  RUNNING: { label: "Running", tone: "primary" },
  CANCEL_REQUESTED: { label: "Cancelling", tone: "warning" },
  DONE: { label: "Done", tone: "success" },
  FAILED: { label: "Failed", tone: "danger" },
  CANCELLED: { label: "Cancelled", tone: "muted" },
};

export function scanStatus(status: ScanStatus) {
  return SCAN_STATUS[status] ?? { label: status, tone: "neutral" as SocTone };
}

/** "1 h 4 min", "3 min 20 s"; empty when the scan has not started. */
export function formatDuration(start: string | null | undefined, end: string | null | undefined) {
  if (!start) return "";

  const from = new Date(start).getTime();
  const to = end ? new Date(end).getTime() : Date.now();
  if (Number.isNaN(from) || Number.isNaN(to)) return "";

  const seconds = Math.max(Math.round((to - from) / 1000), 0);
  if (seconds < 60) return `${seconds} s`;

  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ${seconds % 60} s`;

  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

/** "Every Monday at 02:30" or "Every day at 02:30". */
export function scheduleWhen(schedule: Pick<ExposureSchedule, "frequency" | "weekday" | "time_of_day">) {
  if (schedule.frequency === "weekly" && schedule.weekday !== null) {
    return `Every ${WEEKDAYS[schedule.weekday] ?? "week"} at ${schedule.time_of_day}`;
  }

  return `Every day at ${schedule.time_of_day}`;
}

/** Targets typed one per line, or separated by commas or spaces. */
export function parseTargetList(text: string) {
  return text
    .split(/[\s,;]+/)
    .map((value) => value.trim())
    .filter(Boolean);
}

export function targetsLabel(targets: readonly string[], max = 2) {
  if (targets.length === 0) return "Default targets";
  if (targets.length <= max) return targets.join(", ");

  return `${targets.slice(0, max).join(", ")} +${targets.length - max}`;
}

export function plural(count: number, singular: string, pluralForm = `${singular}s`) {
  return `${formatCount(count)} ${count === 1 ? singular : pluralForm}`;
}

/** CVE ids link to the NVD; check ids (CHK-...) do not. */
export function isCveId(id: string | null | undefined) {
  return /^CVE-\d{4}-\d{4,}$/i.test(id ?? "");
}

export function nvdUrl(cve: string) {
  return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;
}
