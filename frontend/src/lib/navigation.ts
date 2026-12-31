export type NavigationMatch = "exact" | "prefix" | "cases";

export type NavigationIcon =
  | "activity"
  | "bot"
  | "briefcase"
  | "dashboard"
  | "health"
  | "radar"
  | "scan-search"
  | "settings"
  | "shield-alert"
  | "workflow";

export type NavigationItem = {
  href: string;
  label: string;
  match: NavigationMatch;
  external?: boolean;
  roles?: readonly string[];
  requiresAuthentication?: boolean;
  /** Extra words the command palette matches on. */
  keywords?: string;
};

export type NavigationSection = {
  id: string;
  label: string;
  icon: NavigationIcon;
  area: "primary" | "system";
  items: readonly NavigationItem[];
};

export const OBSERVABILITY_HREF = "__OBSERVABILITY__";

const ALL_STANDARD_ROLES = ["ADMIN", "ANALYST", "VIEWER"] as const;
const OPERATOR_ROLES = ["ADMIN", "ANALYST"] as const;

/*
 * Seven primary sections plus two system sections. Pages that used to be
 * separate menu entries are reachable as tabs inside their section
 * (see SectionTabs) and from the command palette.
 */
const NAVIGATION_SECTIONS: readonly NavigationSection[] = [
  {
    id: "overview",
    label: "Overview",
    icon: "dashboard",
    area: "primary",
    items: [
      { href: "/", label: "Operations", match: "exact", keywords: "dashboard home" },
      { href: "/executive", label: "Executive", match: "prefix", keywords: "management posture" },
    ],
  },
  {
    id: "incidents",
    label: "Incidents",
    icon: "shield-alert",
    area: "primary",
    items: [
      { href: "/incidents", label: "Incidents", match: "prefix", keywords: "alerts wazuh" },
      { href: "/network-events", label: "Network events", match: "prefix", keywords: "telemetry suricata" },
      { href: "/dns-telemetry", label: "DNS telemetry", match: "exact", keywords: "domains queries" },
    ],
  },
  {
    id: "cases",
    label: "Cases",
    icon: "briefcase",
    area: "primary",
    items: [
      { href: "/cases", label: "List", match: "cases", keywords: "cases queue" },
      { href: "/cases/kanban", label: "Board", match: "prefix", keywords: "kanban" },
    ],
  },
  {
    id: "detection",
    label: "Detection",
    icon: "radar",
    area: "primary",
    items: [
      { href: "/detection-quality", label: "Quality", match: "prefix", keywords: "synthetic tests coverage" },
    ],
  },
  {
    id: "exposure",
    label: "Exposure",
    icon: "scan-search",
    area: "primary",
    items: [
      {
        href: "/exposure",
        label: "Overview",
        match: "exact",
        keywords: "exposure vulnerabilities vulnerability management cve kev epss risk report",
      },
      {
        href: "/exposure/assets",
        label: "Assets",
        match: "prefix",
        keywords: "inventory devices hosts ip mac vendor services ports nmap",
      },
      {
        href: "/exposure/findings",
        label: "Findings",
        match: "prefix",
        keywords: "vulnerabilities cve kev known exploited epss cvss nvd packages",
      },
      {
        href: "/exposure/scans",
        label: "Scans",
        match: "prefix",
        keywords: "scan nmap network discovery schedule feeds kev epss nvd",
      },
    ],
  },
  {
    id: "soar",
    label: "SOAR",
    icon: "workflow",
    area: "primary",
    items: [
      {
        href: "/soar",
        label: "Activity",
        match: "exact",
        roles: OPERATOR_ROLES,
        keywords: "soar approvals approve requests alerts validate remediation response disk block isolate",
      },
      {
        href: "/soar/devices",
        label: "Devices",
        match: "prefix",
        roles: OPERATOR_ROLES,
        keywords: "soar routers switches firewalls mikrotik cisco fortinet fortigate skills network find address",
      },
    ],
  },
  {
    id: "assistant",
    label: "Assistant",
    icon: "bot",
    area: "primary",
    items: [
      {
        href: "/assistant",
        label: "Assistant",
        match: "prefix",
        roles: OPERATOR_ROLES,
        keywords: "ai chat ask",
      },
    ],
  },
  {
    id: "health",
    label: "Health",
    icon: "health",
    area: "system",
    items: [
      { href: "/health", label: "Platform health", match: "prefix", keywords: "status components worker" },
      {
        href: "/system-information/operation-history",
        label: "Operation history",
        match: "prefix",
        roles: ALL_STANDARD_ROLES,
        keywords: "service restarts",
      },
      {
        href: OBSERVABILITY_HREF,
        label: "Observability",
        match: "exact",
        external: true,
        roles: OPERATOR_ROLES,
        keywords: "grafana prometheus metrics",
      },
    ],
  },
  {
    id: "settings",
    label: "Settings",
    icon: "settings",
    area: "system",
    items: [
      {
        // Exceptions, noise suppressions and the rules that open incidents, with
        // their inventory, review, versions and the governed service restarts.
        href: "/settings/detection-control",
        label: "Detection control",
        match: "prefix",
        roles: ALL_STANDARD_ROLES,
        keywords:
          "rules exceptions suppressions false positives incident policy inventory versions services restart",
      },
      {
        href: "/admin/users",
        label: "Users",
        match: "prefix",
        requiresAuthentication: true,
        keywords: "accounts roles",
      },
      {
        href: "/settings/ai-providers",
        label: "AI providers",
        match: "prefix",
        roles: ALL_STANDARD_ROLES,
        keywords: "llm models deepseek",
      },
      {
        href: "/settings/ai-data-control",
        label: "AI data control",
        match: "prefix",
        roles: ALL_STANDARD_ROLES,
        keywords: "redaction policy",
      },
      {
        href: "/settings/semantic-memory",
        label: "Semantic memory",
        match: "prefix",
        roles: OPERATOR_ROLES,
        keywords: "qdrant knowledge playbooks",
      },
      {
        href: "/system-information/security-audit",
        label: "Security audit",
        match: "prefix",
        roles: ["ADMIN"],
        keywords: "audit log events",
      },
    ],
  },
];

function canShowNavigationItem(item: NavigationItem, role: string | null) {
  if (item.roles) {
    return role !== null && item.roles.includes(role);
  }

  if (item.requiresAuthentication) {
    return role !== null;
  }

  return true;
}

export function getNavigationSections(role: string | null): NavigationSection[] {
  return NAVIGATION_SECTIONS.map((section) => ({
    ...section,
    items: section.items.filter((item) => canShowNavigationItem(item, role)),
  })).filter((section) => section.items.length > 0);
}

export function isNavigationItemActive(pathname: string, item: NavigationItem) {
  if (item.external) return false;
  if (item.match === "exact") return pathname === item.href;

  if (item.match === "cases") {
    return (
      pathname === "/cases" ||
      (pathname.startsWith("/cases/") && !pathname.startsWith("/cases/kanban"))
    );
  }

  return pathname === item.href || pathname.startsWith(`${item.href}/`);
}

export function findActiveSection(
  sections: readonly NavigationSection[],
  pathname: string
): NavigationSection | null {
  return (
    sections.find((section) =>
      section.items.some((item) => isNavigationItemActive(pathname, item))
    ) ?? null
  );
}

/** The page a section opens on: its first internal page. */
export function sectionHref(section: NavigationSection) {
  return section.items.find((item) => !item.external)?.href ?? section.items[0].href;
}

const GRAFANA_URL =
  process.env.NEXT_PUBLIC_GRAFANA_URL ||
  "https://grafana.varqon.net/grafana/d/ai-soc-platform-health/ai-soc-platform-health?orgId=1&refresh=30s";

export function resolveNavigationHref(item: NavigationItem) {
  return item.href === OBSERVABILITY_HREF ? GRAFANA_URL : item.href;
}
