/* Shapes returned by the /exposure API (routers/exposure.py). Datetimes are ISO strings. */

export type RiskBand = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type Criticality = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type AssetSource = "scan" | "wazuh" | "suricata";
export type FindingSource = "wazuh" | "scan" | "check";
export type FindingConfidence = "confirmed" | "version_match" | "version_match_distro" | "observed";
export type FindingStatus = "OPEN" | "FIXED" | "ACCEPTED" | "FALSE_POSITIVE";
/** The statuses an analyst can set; FIXED is only set by the engine. */
export type AnalystFindingStatus = Exclude<FindingStatus, "FIXED">;
export type ScanProfile = "discovery" | "standard" | "full_tcp" | "config_audit" | "udp";
export type ScanTrigger = "manual" | "schedule";
export type ScanStatus =
  | "QUEUED"
  | "RUNNING"
  | "CANCEL_REQUESTED"
  | "DONE"
  | "FAILED"
  | "CANCELLED";
export type ScheduleFrequency = "daily" | "weekly";
export type FeedName = "kev" | "epss" | "nvd";

export type ExposureAsset = {
  id: number;
  ip: string;
  mac: string | null;
  vendor: string | null;
  hostname: string | null;
  label: string | null;
  name: string;
  os_name: string | null;
  os_accuracy: number | null;
  wazuh_agent_id: string | null;
  wazuh_agent_name: string | null;
  criticality: Criticality;
  excluded: boolean;
  notes: string | null;
  sources: AssetSource[];
  first_seen: string | null;
  last_seen: string | null;
  last_scanned_at: string | null;
  last_passive_at: string | null;
  risk_score: number;
  risk_band: RiskBand;
  open_findings: number;
  kev_findings: number;
};

export type ExposureService = {
  id: number;
  asset_id: number;
  protocol: string;
  port: number;
  state: string | null;
  service_name: string | null;
  product: string | null;
  version: string | null;
  extra_info: string | null;
  cpes: string[];
  /** nmap scripts that reported on this port in the last scan that ran them. */
  scripts?: string[];
  is_open: boolean;
  first_seen: string | null;
  last_seen: string | null;
};

export type FindingAssetRef = {
  id: number;
  ip: string;
  name: string;
  criticality: Criticality;
};

export type ExposureFinding = {
  id: number;
  asset_id: number;
  service_id: number | null;
  source: FindingSource;
  confidence: FindingConfidence;
  cve_id: string;
  title: string | null;
  package_name: string | null;
  package_version: string | null;
  cvss_score: number | null;
  cvss_version: string | null;
  cvss_vector: string | null;
  cvss_severity: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
  kev: boolean;
  kev_date_added: string | null;
  kev_due_date: string | null;
  kev_ransomware: "Known" | "Unknown" | null;
  risk_score: number;
  risk_band: RiskBand;
  status: FindingStatus;
  status_reason: string | null;
  status_changed_by: string | null;
  status_changed_at: string | null;
  first_seen: string | null;
  last_seen: string | null;
  fixed_at: string | null;
  details: Record<string, unknown>;
  /** Present in list endpoints and in the summary. */
  asset?: FindingAssetRef;
};

export type ScanSummary = {
  discovered?: string[];
  service_scanned?: string[];
  skipped_excluded?: string[];
};

export type ExposureScan = {
  id: number;
  trigger: ScanTrigger;
  schedule_id: number | null;
  profile: ScanProfile;
  targets: string[];
  exclusions: string[];
  status: ScanStatus;
  requested_by: string | null;
  requested_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  hosts_up: number | null;
  services_found: number | null;
  findings_new: number | null;
  error: string | null;
  summary: ScanSummary;
};

export type ExposureSchedule = {
  id: number;
  name: string;
  profile: ScanProfile;
  targets: string[];
  exclusions: string[];
  frequency: ScheduleFrequency;
  /** 0 is Monday; null for a daily schedule. */
  weekday: number | null;
  /** "HH:MM" in the SOC time zone. */
  time_of_day: string;
  enabled: boolean;
  last_run_at: string | null;
  next_run_at: string | null;
  created_by: string | null;
  created_at: string | null;
  updated_at: string | null;
};

export type ScheduleBody = {
  name: string;
  profile: ScanProfile;
  targets: string[];
  exclusions: string[];
  frequency: ScheduleFrequency;
  weekday: number | null;
  time_of_day: string;
  enabled: boolean;
};

export type FeedState = {
  feed: FeedName;
  last_attempt_at: string | null;
  last_success_at: string | null;
  sync_requested_at: string | null;
  records: number;
  version: string | null;
  error: string | null;
  /** A JSON string. */
  details: string | null;
};

export type TrendPoint = {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
};

export type ExposureSummary = {
  generated_at: string;
  exposure_score: number;
  exposure_band: RiskBand;
  assets: {
    total: number;
    new_last_7_days: number;
    scanned: number;
    with_agent: number;
    with_open_findings: number;
    excluded: number;
  };
  findings: {
    open: number;
    by_band: { critical: number; high: number; medium: number; low: number };
    kev: number;
    epss_high: number;
    by_source: Partial<Record<FindingSource, number>>;
  };
  top_assets: ExposureAsset[];
  top_findings: ExposureFinding[];
  trend: TrendPoint[];
  last_scan: ExposureScan | null;
  feeds: FeedState[];
};

export type ExposureSettings = {
  default_targets: string[];
  default_exclusions: string[];
  allowed_networks: string[];
  profiles: ScanProfile[];
  criticality_values: Criticality[];
  finding_statuses: AnalystFindingStatus[];
};

export type AssetDetail = {
  asset: ExposureAsset;
  services: ExposureService[];
  findings: ExposureFinding[];
};

export type AssetUpdate = Partial<Pick<ExposureAsset, "label" | "criticality" | "notes" | "excluded">>;

export type PagedResponse<T> = { total: number; items: T[] };
export type ItemsResponse<T> = { items: T[] };
