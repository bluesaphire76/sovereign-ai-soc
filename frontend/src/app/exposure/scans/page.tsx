"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { CalendarPlus, CheckCircle2, Pencil, Play, RefreshCw, Trash2 } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseButton,
  EnterpriseConfirmationDialog,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseIconButton,
  EnterprisePageHeader,
  EnterpriseSection,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { formatDateTime, relativeTime } from "@/lib/format";
import { SOC_TABLE_CLASSES, SOC_TONE_CLASSES, cx, type SocTone } from "@/lib/semantic-styles";
import { errorMessage, getJson, sendJson } from "../api";
import { Notice, ScanStatusBadge, useExposureUser } from "../components";
import {
  ACTIVE_SCAN_STATUSES,
  FEED_LABELS,
  FEED_NAMES,
  PROFILE_LABELS,
  formatCount,
  formatDuration,
  plural,
  scheduleWhen,
  targetsLabel,
} from "../format";
import type {
  ExposureScan,
  ExposureSchedule,
  ExposureSettings,
  FeedName,
  FeedState,
  ItemsResponse,
} from "../types";
import ScanDialog from "./ScanDialog";
import ScheduleDialog from "./ScheduleDialog";

const POLL_MS = 10_000;

type ScheduleEditor = { schedule: ExposureSchedule | null };

function isActive(scan: ExposureScan) {
  return ACTIVE_SCAN_STATUSES.has(scan.status);
}

/** A feed download is pending while its request is newer than its last attempt. */
function syncPending(feed: FeedState | undefined) {
  if (!feed?.sync_requested_at) return false;
  if (!feed.last_attempt_at) return true;
  return new Date(feed.sync_requested_at).getTime() > new Date(feed.last_attempt_at).getTime();
}

export default function ExposureScansPage() {
  const { isAdmin } = useExposureUser();
  const [scans, setScans] = useState<ExposureScan[] | null>(null);
  const [schedules, setSchedules] = useState<ExposureSchedule[] | null>(null);
  const [feeds, setFeeds] = useState<FeedState[] | null>(null);
  const [settings, setSettings] = useState<ExposureSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [scanDialogOpen, setScanDialogOpen] = useState(false);
  const [scheduleEditor, setScheduleEditor] = useState<ScheduleEditor | null>(null);
  const [cancelTarget, setCancelTarget] = useState<ExposureScan | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ExposureSchedule | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setRefreshing(true);
      setError(null);
      const [scanData, scheduleData, feedData] = await Promise.all([
        getJson<ItemsResponse<ExposureScan>>("/exposure/scans"),
        getJson<ItemsResponse<ExposureSchedule>>("/exposure/schedules"),
        getJson<ItemsResponse<FeedState>>("/exposure/feeds"),
      ]);
      setScans(scanData.items);
      setSchedules(scheduleData.items);
      setFeeds(feedData.items);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  // Defaults for the scan and schedule forms; the page works without them.
  const loadSettings = useCallback(async () => {
    try {
      setSettings(await getJson<ExposureSettings>("/exposure/settings"));
    } catch {
      setSettings(null);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void load();
      void loadSettings();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [load, loadSettings]);

  const feedMap = useMemo(
    () => new Map<FeedName, FeedState>((feeds ?? []).map((feed) => [feed.feed, feed])),
    [feeds]
  );
  const scheduleNames = useMemo(
    () => new Map<number, string>((schedules ?? []).map((schedule) => [schedule.id, schedule.name])),
    [schedules]
  );
  const activeScans = (scans ?? []).filter(isActive).length;
  const polling = activeScans > 0 || FEED_NAMES.some((name) => syncPending(feedMap.get(name)));

  // While a scan runs or a feed download waits, refresh every 10 s.
  useEffect(() => {
    if (!polling) return;

    const interval = window.setInterval(() => {
      void load();
    }, POLL_MS);

    return () => window.clearInterval(interval);
  }, [load, polling]);

  function startAction() {
    setActionError(null);
    setNotice(null);
  }

  async function cancelScan(scan: ExposureScan) {
    try {
      setBusy(true);
      startAction();
      await sendJson<ExposureScan>(`/exposure/scans/${scan.id}/cancel`, "POST");
      setNotice(
        scan.status === "QUEUED"
          ? `Scan #${scan.id} was cancelled before it started.`
          : `Scan #${scan.id} stops after the current step.`
      );
      await load();
    } catch (err) {
      setActionError(`Scan #${scan.id} could not be cancelled: ${errorMessage(err)}`);
    } finally {
      setBusy(false);
      setCancelTarget(null);
    }
  }

  async function deleteSchedule(schedule: ExposureSchedule) {
    try {
      setBusy(true);
      startAction();
      await sendJson<null>(`/exposure/schedules/${schedule.id}`, "DELETE");
      setNotice(`Schedule “${schedule.name}” was deleted. Scans it started stay in the history.`);
      await load();
    } catch (err) {
      setActionError(`The schedule could not be deleted: ${errorMessage(err)}`);
    } finally {
      setBusy(false);
      setDeleteTarget(null);
    }
  }

  async function syncFeeds() {
    try {
      setBusy(true);
      startAction();
      const result = await sendJson<ItemsResponse<FeedState>>("/exposure/feeds/sync", "POST", {
        feeds: [...FEED_NAMES],
      });
      if (result) setFeeds(result.items);
      setNotice("Download requested: the worker fetches KEV, EPSS and NVD within a few minutes, then rescores the findings.");
    } catch (err) {
      setActionError(`The feed download could not be requested: ${errorMessage(err)}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AppShell width="wide">
      <EnterprisePageHeader
        title="Scans"
        description="Active scans fill the inventory with hosts, open ports and service versions. Schedules repeat them; the data feeds score what they find."
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh scans"
            onClick={() => void load()}
            disabled={refreshing}
          />
        }
        primaryAction={
          isAdmin ? (
            <EnterpriseButton
              tone="primary"
              size="xs"
              icon={<Play aria-hidden="true" className="h-3.5 w-3.5" />}
              onClick={() => {
                startAction();
                setScanDialogOpen(true);
              }}
              disabled={activeScans >= 3}
              title={activeScans >= 3 ? "Three scans are already queued or running" : undefined}
            >
              New scan
            </EnterpriseButton>
          ) : undefined
        }
      />

      <div className="space-y-6">
        {error && (
          <EnterpriseErrorState
            title="The scans could not be loaded"
            message={`${error}${scans ? ". The last loaded data remains visible." : ""}`}
            onRetry={load}
          />
        )}
        {actionError && <EnterpriseErrorState title="The action failed" message={actionError} />}
        {notice && (
          <Notice tone="success" icon={<CheckCircle2 aria-hidden="true" className="h-4 w-4" />}>
            {notice}
          </Notice>
        )}

        <EnterpriseSection
          title="Scans"
          description={
            activeScans > 0
              ? `${plural(activeScans, "scan")} queued or running · this list refreshes every 10 s`
              : "The latest 50 scans, newest first."
          }
          className="overflow-hidden"
        >
          <div className="-mx-5 -mb-5">
            {loading ? (
              <EnterpriseSkeleton label="Loading scans" rows={5} className="px-5 pb-5" />
            ) : !scans || scans.length === 0 ? (
              <EnterpriseEmptyState
                title="No scan yet"
                description={
                  isAdmin
                    ? "Start a scan to discover the hosts on your networks and the services they expose."
                    : "An administrator starts or schedules the scans."
                }
                action={
                  isAdmin ? (
                    <EnterpriseButton tone="primary" size="xs" onClick={() => setScanDialogOpen(true)}>
                      New scan
                    </EnterpriseButton>
                  ) : undefined
                }
                className="border-t border-slate-800 py-10"
              />
            ) : (
              <div className="relative overflow-x-auto border-t border-slate-800">
                <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[1180px]")}>
                  <colgroup>
                    <col className="w-[8rem]" />
                    <col className="w-[7rem]" />
                    <col />
                    <col className="w-[10rem]" />
                    <col className="w-[11.5rem]" />
                    <col className="w-[5.5rem]" />
                    <col className="w-[5.5rem]" />
                    <col className="w-[6.5rem]" />
                    <col className="w-[13rem]" />
                  </colgroup>
                  <thead className={SOC_TABLE_CLASSES.head}>
                    <tr>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>Status</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Profile</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Targets</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Requested</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Run</th>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "text-right")}>Hosts up</th>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "text-right")}>Services</th>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "text-right")}>New findings</th>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>
                        {isAdmin ? "Error and actions" : "Error"}
                      </th>
                    </tr>
                  </thead>
                  <tbody className={SOC_TABLE_CLASSES.body}>
                    {scans.map((scan) => (
                      <ScanRow
                        key={scan.id}
                        scan={scan}
                        scheduleName={scan.schedule_id !== null ? scheduleNames.get(scan.schedule_id) : undefined}
                        canCancel={isAdmin}
                        busy={busy}
                        onCancel={() => {
                          startAction();
                          setCancelTarget(scan);
                        }}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </EnterpriseSection>

        <EnterpriseSection
          title="Schedules"
          description="Recurring scans, at a fixed time in the SOC time zone."
          actions={
            isAdmin ? (
              <EnterpriseButton
                size="xs"
                icon={<CalendarPlus aria-hidden="true" className="h-3.5 w-3.5" />}
                onClick={() => {
                  startAction();
                  setScheduleEditor({ schedule: null });
                }}
              >
                New schedule
              </EnterpriseButton>
            ) : undefined
          }
          className="overflow-hidden"
        >
          <div className="-mx-5 -mb-5">
            {loading ? (
              <EnterpriseSkeleton label="Loading schedules" rows={2} className="px-5 pb-5" />
            ) : !schedules || schedules.length === 0 ? (
              <EnterpriseEmptyState
                title="No schedule"
                description="Without a schedule, the inventory only changes when somebody starts a scan or Wazuh reports."
                className="border-t border-slate-800 py-8"
              />
            ) : (
              <div className="relative overflow-x-auto border-t border-slate-800">
                <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[980px]")}>
                  <colgroup>
                    <col className="w-[14rem]" />
                    <col className="w-[13rem]" />
                    <col />
                    <col className="w-[10rem]" />
                    <col className="w-[10rem]" />
                    <col className="w-[7rem]" />
                    {isAdmin && <col className="w-[6rem]" />}
                  </colgroup>
                  <thead className={SOC_TABLE_CLASSES.head}>
                    <tr>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>Name</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>When</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Targets</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Next run</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Last run</th>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, !isAdmin && "pr-5")}>State</th>
                      {isAdmin && (
                        <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>
                          <span className="sr-only">Actions</span>
                        </th>
                      )}
                    </tr>
                  </thead>
                  <tbody className={SOC_TABLE_CLASSES.body}>
                    {schedules.map((schedule) => (
                      <tr key={schedule.id} className={SOC_TABLE_CLASSES.row}>
                        <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5")}>
                          <span className="break-words font-medium text-slate-100">{schedule.name}</span>
                          <span className={SOC_TABLE_CLASSES.secondary}>
                            {PROFILE_LABELS[schedule.profile]?.label ?? schedule.profile} profile
                          </span>
                        </td>
                        <td className={SOC_TABLE_CLASSES.cell}>{scheduleWhen(schedule)}</td>
                        <td className={SOC_TABLE_CLASSES.cell}>
                          <TargetsCell targets={schedule.targets} exclusions={schedule.exclusions} />
                        </td>
                        <td className={SOC_TABLE_CLASSES.cell}>
                          {schedule.enabled && schedule.next_run_at ? (
                            formatDateTime(schedule.next_run_at)
                          ) : (
                            <span className="text-slate-500">-</span>
                          )}
                        </td>
                        <td className={SOC_TABLE_CLASSES.cell}>
                          {schedule.last_run_at ? (
                            <>
                              {relativeTime(schedule.last_run_at)}
                              <span className={SOC_TABLE_CLASSES.secondary}>{formatDateTime(schedule.last_run_at)}</span>
                            </>
                          ) : (
                            <span className="text-slate-500">Never</span>
                          )}
                        </td>
                        <td className={cx(SOC_TABLE_CLASSES.cell, !isAdmin && "pr-5")}>
                          <StateText tone={schedule.enabled ? "success" : "muted"}>
                            {schedule.enabled ? "Enabled" : "Paused"}
                          </StateText>
                        </td>
                        {isAdmin && (
                          <td className={cx(SOC_TABLE_CLASSES.cell, "pr-5")}>
                            <div className="flex justify-end gap-1">
                              <EnterpriseIconButton
                                icon={<Pencil aria-hidden="true" className="h-4 w-4" />}
                                label={`Edit ${schedule.name}`}
                                title={`Edit ${schedule.name}`}
                                tooltip=""
                                tone="ghost"
                                disabled={busy}
                                onClick={() => {
                                  startAction();
                                  setScheduleEditor({ schedule });
                                }}
                              />
                              <EnterpriseIconButton
                                icon={<Trash2 aria-hidden="true" className="h-4 w-4" />}
                                label={`Delete ${schedule.name}`}
                                title={`Delete ${schedule.name}`}
                                tooltip=""
                                tone="ghost"
                                disabled={busy}
                                onClick={() => {
                                  startAction();
                                  setDeleteTarget(schedule);
                                }}
                              />
                            </div>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </EnterpriseSection>

        <div id="feeds" className="scroll-mt-6">
          <EnterpriseSection
            title="Data feeds"
            description="Downloaded by the worker every day: they score every finding."
            actions={
              isAdmin ? (
                <EnterpriseButton
                  size="xs"
                  icon={<RefreshCw aria-hidden="true" className="h-3.5 w-3.5" />}
                  onClick={() => void syncFeeds()}
                  disabled={busy || FEED_NAMES.every((name) => syncPending(feedMap.get(name)))}
                >
                  Refresh now
                </EnterpriseButton>
              ) : undefined
            }
            className="overflow-hidden"
          >
            <div className="-mx-5 -mb-5">
              {loading ? (
                <EnterpriseSkeleton label="Loading data feeds" rows={3} className="px-5 pb-5" />
              ) : (
                <div className="relative overflow-x-auto border-t border-slate-800">
                  <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[880px]")}>
                    <colgroup>
                      <col className="w-[16rem]" />
                      <col className="w-[11rem]" />
                      <col className="w-[8rem]" />
                      <col className="w-[10rem]" />
                      <col />
                    </colgroup>
                    <thead className={SOC_TABLE_CLASSES.head}>
                      <tr>
                        <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>Feed</th>
                        <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Last success</th>
                        <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "text-right")}>Records</th>
                        <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Version</th>
                        <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>State</th>
                      </tr>
                    </thead>
                    <tbody className={SOC_TABLE_CLASSES.body}>
                      {FEED_NAMES.map((name) => (
                        <FeedRow key={name} name={name} feed={feedMap.get(name)} />
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </EnterpriseSection>
        </div>
      </div>

      {scanDialogOpen && (
        <ScanDialog
          settings={settings}
          onClose={() => setScanDialogOpen(false)}
          onStarted={(scan) => {
            setScanDialogOpen(false);
            setNotice(scan ? `Scan #${scan.id} is queued. This page follows it every 10 s.` : "The scan is queued.");
            void load();
          }}
        />
      )}

      {scheduleEditor && (
        <ScheduleDialog
          schedule={scheduleEditor.schedule}
          settings={settings}
          onClose={() => setScheduleEditor(null)}
          onSaved={(saved) => {
            const created = scheduleEditor.schedule === null;
            setScheduleEditor(null);
            setNotice(
              saved
                ? `Schedule “${saved.name}” ${created ? "created" : "saved"}.${saved.enabled && saved.next_run_at ? ` Next run: ${formatDateTime(saved.next_run_at)}.` : ""}`
                : "Schedule saved."
            );
            void load();
          }}
        />
      )}

      <EnterpriseConfirmationDialog
        open={cancelTarget !== null}
        title={cancelTarget ? `Cancel scan #${cancelTarget.id}?` : "Cancel scan?"}
        description={
          cancelTarget?.status === "RUNNING"
            ? "The scan stops after the current step. What it found so far stays in the inventory."
            : "The scan has not started yet: it is removed from the queue."
        }
        confirmLabel="Cancel scan"
        cancelLabel="Keep it"
        confirmTone="warning"
        busy={busy}
        onCancel={() => setCancelTarget(null)}
        onConfirm={async () => {
          if (cancelTarget) await cancelScan(cancelTarget);
        }}
      />

      <EnterpriseConfirmationDialog
        open={deleteTarget !== null}
        title={deleteTarget ? `Delete the schedule “${deleteTarget.name}”?` : "Delete the schedule?"}
        description="No scan starts from it any more. Scans it already ran stay in the history."
        confirmLabel="Delete schedule"
        busy={busy}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={async () => {
          if (deleteTarget) await deleteSchedule(deleteTarget);
        }}
      />
    </AppShell>
  );
}

function StateText({ tone, children }: { tone: SocTone; children: string }) {
  return (
    <span className="inline-flex items-center gap-2 text-sm text-slate-200">
      <span aria-hidden="true" className={cx("h-2 w-2 shrink-0 rounded-full", SOC_TONE_CLASSES[tone].dot)} />
      {children}
    </span>
  );
}

function TargetsCell({ targets, exclusions }: { targets: string[]; exclusions: string[] }) {
  return (
    <>
      <span className="block truncate font-mono text-[13px]" title={targets.join(", ")}>
        {targetsLabel(targets)}
      </span>
      {exclusions.length > 0 && (
        <span className={SOC_TABLE_CLASSES.secondary} title={`Excluded: ${exclusions.join(", ")}`}>
          {formatCount(exclusions.length)} excluded
        </span>
      )}
    </>
  );
}

function ScanRow({
  scan,
  scheduleName,
  canCancel,
  busy,
  onCancel,
}: {
  scan: ExposureScan;
  scheduleName?: string;
  canCancel: boolean;
  busy: boolean;
  onCancel: () => void;
}) {
  const done = scan.status === "DONE";
  const duration = formatDuration(scan.started_at, scan.finished_at);
  const trigger =
    scan.trigger === "schedule" ? (scheduleName ? `Schedule “${scheduleName}”` : "Schedule") : "Manual";
  const cancellable = scan.status === "QUEUED" || scan.status === "RUNNING";

  return (
    <tr className={SOC_TABLE_CLASSES.row}>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5")}>
        <ScanStatusBadge status={scan.status} />
        <span className={SOC_TABLE_CLASSES.secondary}>#{scan.id}</span>
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>{PROFILE_LABELS[scan.profile]?.label ?? scan.profile}</td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <TargetsCell targets={scan.targets} exclusions={scan.exclusions} />
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <span className="block truncate">{scan.requested_by ?? "system"}</span>
        <span className={cx(SOC_TABLE_CLASSES.secondary, "truncate")} title={formatDateTime(scan.requested_at)}>
          {trigger} · {relativeTime(scan.requested_at) || "-"}
        </span>
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {scan.started_at ? formatDateTime(scan.started_at) : <span className="text-slate-500">Not started</span>}
        {scan.started_at && (
          <span className={SOC_TABLE_CLASSES.secondary}>
            {scan.finished_at
              ? `${duration} · ended ${formatDateTime(scan.finished_at).split(", ")[1] ?? ""}`
              : `Running for ${duration}`}
          </span>
        )}
        {!scan.started_at && scan.finished_at && (
          <span className={SOC_TABLE_CLASSES.secondary}>Ended {formatDateTime(scan.finished_at)}</span>
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "text-right tabular-nums")}>
        {done || scan.hosts_up ? formatCount(scan.hosts_up) : <span className="text-slate-500">-</span>}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "text-right tabular-nums")}>
        {done || scan.services_found ? formatCount(scan.services_found) : <span className="text-slate-500">-</span>}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "text-right tabular-nums")}>
        {done || scan.findings_new ? formatCount(scan.findings_new) : <span className="text-slate-500">-</span>}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pr-5")}>
        <div className="flex items-start justify-between gap-2">
          {scan.error ? (
            <span className={cx("line-clamp-2 min-w-0 break-words text-xs", SOC_TONE_CLASSES.danger.text)} title={scan.error}>
              {scan.error}
            </span>
          ) : (
            <span className="text-slate-500">-</span>
          )}
          {canCancel && cancellable && (
            <EnterpriseButton size="xs" tone="warning" onClick={onCancel} disabled={busy} ariaLabel={`Cancel scan ${scan.id}`}>
              Cancel
            </EnterpriseButton>
          )}
        </div>
      </td>
    </tr>
  );
}

function FeedRow({ name, feed }: { name: FeedName; feed: FeedState | undefined }) {
  const pending = syncPending(feed);
  const state: { tone: SocTone; label: string } = feed?.error
    ? { tone: "warning", label: "Last download failed" }
    : pending
      ? { tone: "primary", label: "Download requested" }
      : feed?.last_success_at
        ? { tone: "success", label: "Up to date" }
        : { tone: "muted", label: "Not downloaded yet" };

  return (
    <tr className={SOC_TABLE_CLASSES.row}>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5")}>
        <span className="font-medium text-slate-100">{FEED_LABELS[name].label}</span>
        <span className={SOC_TABLE_CLASSES.secondary}>{FEED_LABELS[name].description}</span>
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {feed?.last_success_at ? (
          <>
            {relativeTime(feed.last_success_at)}
            <span className={SOC_TABLE_CLASSES.secondary}>{formatDateTime(feed.last_success_at)}</span>
          </>
        ) : (
          <span className="text-slate-500">Never</span>
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "text-right tabular-nums")}>
        {feed?.records ? formatCount(feed.records) : <span className="text-slate-500">-</span>}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "break-all font-mono text-[13px]")}>
        {feed?.version ?? <span className="font-sans text-slate-500">-</span>}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pr-5")}>
        <StateText tone={state.tone}>{state.label}</StateText>
        {feed?.error && (
          <span
            className={cx("mt-0.5 block line-clamp-2 break-words text-xs", SOC_TONE_CLASSES.warning.text)}
            title={feed.error}
          >
            {feed.error}
          </span>
        )}
        {pending && feed?.error && (
          <span className={SOC_TABLE_CLASSES.secondary}>A new download is requested.</span>
        )}
        {feed?.last_attempt_at && feed.last_attempt_at !== feed.last_success_at && !feed.error && (
          <span className={SOC_TABLE_CLASSES.secondary}>Last attempt {relativeTime(feed.last_attempt_at)}</span>
        )}
      </td>
    </tr>
  );
}
