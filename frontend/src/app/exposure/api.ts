import { downloadBackendFile } from "@/lib/download";

export { errorMessage, getJson, sendJson } from "@/lib/api";

export type ReportFormat = "markdown" | "csv" | "pdf";

const REPORT_FILENAMES: Record<ReportFormat, string> = {
  markdown: "exposure-report.md",
  csv: "exposure-findings.csv",
  pdf: "exposure-report.pdf",
};

/** Downloads the exposure report with the session token, like the incident and case exports. */
export function downloadExposureReport(format: ReportFormat) {
  return downloadBackendFile(`/exposure/report?format=${format}`, REPORT_FILENAMES[format]);
}
