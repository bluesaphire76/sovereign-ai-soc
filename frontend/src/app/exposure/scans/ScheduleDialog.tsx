"use client";

import { useState, type FormEvent } from "react";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseButton,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseModal,
} from "@/components/enterprise";
import { errorMessage, sendJson } from "../api";
import { WEEKDAYS, parseTargetList } from "../format";
import type {
  ExposureSchedule,
  ExposureSettings,
  ScanProfile,
  ScheduleBody,
  ScheduleFrequency,
} from "../types";
import { ActiveScanWarning, ScanScopeFields } from "./ScanDialog";

type ScheduleForm = {
  name: string;
  profile: ScanProfile;
  targets: string;
  exclusions: string;
  frequency: ScheduleFrequency;
  weekday: number;
  timeOfDay: string;
  enabled: boolean;
};

function initialForm(schedule: ExposureSchedule | null, settings: ExposureSettings | null): ScheduleForm {
  if (schedule) {
    return {
      name: schedule.name,
      profile: schedule.profile,
      targets: schedule.targets.join("\n"),
      exclusions: schedule.exclusions.join("\n"),
      frequency: schedule.frequency,
      weekday: schedule.weekday ?? 0,
      timeOfDay: schedule.time_of_day,
      enabled: schedule.enabled,
    };
  }

  return {
    name: "",
    profile: "standard",
    targets: (settings?.default_targets ?? []).join("\n"),
    exclusions: (settings?.default_exclusions ?? []).join("\n"),
    frequency: "weekly",
    weekday: 6,
    timeOfDay: "02:30",
    enabled: true,
  };
}

const TIME_PATTERN = /^([01]\d|2[0-3]):[0-5]\d$/;

/** Create or change a recurring scan. */
export default function ScheduleDialog({
  schedule,
  settings,
  onClose,
  onSaved,
}: {
  schedule: ExposureSchedule | null;
  settings: ExposureSettings | null;
  onClose: () => void;
  onSaved: (schedule: ExposureSchedule | null) => void;
}) {
  const [form, setForm] = useState<ScheduleForm>(() => initialForm(schedule, settings));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const targetList = parseTargetList(form.targets);
  const valid = form.name.trim().length > 0 && targetList.length > 0 && TIME_PATTERN.test(form.timeOfDay);

  function update(changes: Partial<ScheduleForm>) {
    setForm((current) => ({ ...current, ...changes }));
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving || !valid) return;

    const body: ScheduleBody = {
      name: form.name.trim(),
      profile: form.profile,
      targets: targetList,
      exclusions: parseTargetList(form.exclusions),
      frequency: form.frequency,
      weekday: form.frequency === "weekly" ? form.weekday : null,
      time_of_day: form.timeOfDay,
      enabled: form.enabled,
    };

    try {
      setSaving(true);
      setError(null);
      const saved = schedule
        ? await sendJson<ExposureSchedule>(`/exposure/schedules/${schedule.id}`, "PUT", body)
        : await sendJson<ExposureSchedule>("/exposure/schedules", "POST", body);
      onSaved(saved);
    } catch (err) {
      setError(errorMessage(err));
      setSaving(false);
    }
  }

  return (
    <EnterpriseModal
      open
      title={schedule ? `Edit schedule: ${schedule.name}` : "New schedule"}
      description="The worker starts the scan at the chosen time, in the SOC time zone."
      onClose={onClose}
      closeDisabled={saving}
      className="!w-[min(44rem,calc(100vw-2rem))]"
    >
      <form onSubmit={submit} className="space-y-4">
        <fieldset disabled={saving} className="grid min-w-0 gap-4 sm:grid-cols-2">
          <EnterpriseField label="Name" className="sm:col-span-2">
            <input
              value={form.name}
              maxLength={80}
              required
              onChange={(event) => update({ name: event.target.value })}
              placeholder="Weekly LAN scan"
              className={ENTERPRISE_FIELD_CLASS}
            />
          </EnterpriseField>

          <EnterpriseField label="Frequency">
            <select
              value={form.frequency}
              onChange={(event) => update({ frequency: event.target.value as ScheduleFrequency })}
              className={ENTERPRISE_FIELD_CLASS}
            >
              <option value="daily">Every day</option>
              <option value="weekly">Every week</option>
            </select>
          </EnterpriseField>

          <div className="grid min-w-0 grid-cols-2 gap-4">
            {form.frequency === "weekly" ? (
              <EnterpriseField label="Day">
                <select
                  value={form.weekday}
                  onChange={(event) => update({ weekday: Number(event.target.value) })}
                  className={ENTERPRISE_FIELD_CLASS}
                >
                  {WEEKDAYS.map((day, index) => (
                    <option key={day} value={index}>
                      {day}
                    </option>
                  ))}
                </select>
              </EnterpriseField>
            ) : null}
            <EnterpriseField label="Time" className={form.frequency === "weekly" ? undefined : "col-span-2"}>
              <input
                type="time"
                value={form.timeOfDay}
                step={60}
                required
                onChange={(event) => update({ timeOfDay: event.target.value.slice(0, 5) })}
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>
          </div>

          <ScanScopeFields
            profile={form.profile}
            targets={form.targets}
            exclusions={form.exclusions}
            allowedNetworks={settings?.allowed_networks ?? []}
            onChange={(changes) => update(changes)}
          />

          <label className="flex items-center gap-2.5 text-sm text-slate-300 sm:col-span-2">
            <input
              type="checkbox"
              checked={form.enabled}
              onChange={(event) => update({ enabled: event.target.checked })}
              className="h-4 w-4"
            />
            Enabled
          </label>
        </fieldset>

        <ActiveScanWarning />

        {error && <EnterpriseErrorState title="The schedule was not saved" message={error} />}

        <div className="flex flex-wrap justify-end gap-2 border-t border-slate-800 pt-4">
          <EnterpriseButton onClick={onClose} disabled={saving}>
            Cancel
          </EnterpriseButton>
          <EnterpriseButton tone="primary" type="submit" disabled={saving || !valid}>
            {saving ? "Saving..." : schedule ? "Save" : "Create schedule"}
          </EnterpriseButton>
        </div>
      </form>
    </EnterpriseModal>
  );
}
