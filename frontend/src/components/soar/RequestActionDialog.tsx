"use client";

import { useEffect, useState } from "react";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { errorMessage, getJson, sendJson } from "@/lib/api";
import { minutesLabel, type SoarDevices, type SoarSkill } from "@/lib/soar";
import FormDialog from "./FormDialog";

type IncidentAddress = { address: string; role: string; name: string | null; obstacle: string | null };

type Choice = {
  id: string;
  deviceId: number;
  deviceName: string;
  action: SoarSkill["actions"][number];
};

const OTHER = "other";
const DURATIONS = [5, 15, 30, 60, 120, 240, 480, 720, 1440];

/** What the devices that are ready let the SOC do. */
function readChoices(devices: SoarDevices, skills: SoarSkill[]): Choice[] {
  return devices.items
    .filter((device) => device.enabled && device.actions_enabled && device.status === "OK")
    .flatMap((device) => {
      const skill = skills.find((item) => item.key === device.skill && item.enabled);
      return (skill?.actions ?? []).map((action) => ({
        id: `${device.id}:${action.key}`,
        deviceId: device.id,
        deviceName: device.name,
        action,
      }));
    });
}

function durations({ min, max, default: usual }: Choice["action"]["minutes"]) {
  return [...new Set([...DURATIONS, usual])]
    .filter((value) => value >= min && value <= max)
    .sort((a, b) => a - b);
}

/** Ask for an action on a device. The SOC tries it without changes, an administrator decides. */
export default function RequestActionDialog({
  incidentId,
  onClose,
  onRequested,
}: {
  incidentId?: number;
  onClose: () => void;
  onRequested: () => void;
}) {
  const [choices, setChoices] = useState<Choice[] | null>(null);
  const [addresses, setAddresses] = useState<IncidentAddress[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [choiceId, setChoiceId] = useState("");
  const [picked, setPicked] = useState(OTHER);
  const [typed, setTyped] = useState("");
  const [minutes, setMinutes] = useState(0);
  const [reason, setReason] = useState("");

  useEffect(() => {
    let active = true;

    Promise.all([
      getJson<SoarDevices>("/soar/devices"),
      getJson<{ items: SoarSkill[] }>("/soar/skills"),
      incidentId
        ? getJson<{ items: IncidentAddress[] }>(`/soar/incidents/${incidentId}/addresses`)
        : { items: [] },
    ])
      .then(([devices, skills, found]) => {
        if (!active) return;
        const available = readChoices(devices, skills.items);
        setChoices(available);
        setChoiceId(available[0]?.id ?? "");
        setMinutes(available[0]?.action.minutes.default ?? 0);
        setAddresses(found.items);
        setPicked(found.items.find((item) => !item.obstacle)?.address ?? OTHER);
      })
      .catch((err) => active && setLoadError(errorMessage(err)));

    return () => {
      active = false;
    };
  }, [incidentId]);

  const choice = choices?.find((item) => item.id === choiceId);
  const target = picked === OTHER ? typed.trim() : picked;

  function choose(id: string) {
    setChoiceId(id);
    setMinutes(choices?.find((item) => item.id === id)?.action.minutes.default ?? 0);
  }

  async function send() {
    if (!choice) return;
    await sendJson("/soar/actions", "POST", {
      device_id: choice.deviceId,
      action: choice.action.key,
      target,
      minutes,
      reason: reason.trim(),
      incident_id: incidentId ?? null,
    });
    onRequested();
  }

  return (
    <FormDialog
      title="Request an action on the network"
      description="The SOC tries it without changing anything, then an administrator decides."
      submitLabel={choice ? "Send request" : null}
      busyLabel="Sending..."
      disabled={!target || !reason.trim()}
      errorTitle="The request was not sent"
      onSubmit={send}
      onClose={onClose}
    >
      {loadError && <EnterpriseErrorState title="The devices could not be loaded" message={loadError} />}
      {choices === null && !loadError && <EnterpriseSkeleton label="Loading devices" />}
      {choices?.length === 0 && (
        <EnterpriseEmptyState
          title="No device accepts actions"
          description="An administrator connects a device and allows actions on it."
          action={
            <EnterpriseButton href="/soar/devices" size="xs">
              Open SOAR devices
            </EnterpriseButton>
          }
        />
      )}
      {choices && choice && (
        <>
          {addresses.length > 0 && (
            <EnterpriseField label="Address" hint="From the fields of the alert, not from its text.">
              <select
                value={picked}
                onChange={(event) => setPicked(event.target.value)}
                className={ENTERPRISE_FIELD_CLASS}
              >
                {addresses.map((item) => (
                  <option key={item.address} value={item.address} disabled={Boolean(item.obstacle)}>
                    {[item.address, item.role.toLowerCase(), item.name, item.obstacle && "protected"]
                      .filter(Boolean)
                      .join(" · ")}
                  </option>
                ))}
                <option value={OTHER}>Another address</option>
              </select>
            </EnterpriseField>
          )}
          {picked === OTHER && (
            <EnterpriseField label={addresses.length > 0 ? "Another address" : "Address"} hint="One IPv4 address.">
              <input
                value={typed}
                onChange={(event) => setTyped(event.target.value)}
                autoComplete="off"
                spellCheck={false}
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>
          )}
          <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_9rem]">
            <EnterpriseField label="Action">
              <select
                value={choiceId}
                onChange={(event) => choose(event.target.value)}
                className={ENTERPRISE_FIELD_CLASS}
              >
                {choices.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.action.title} · {item.deviceName}
                  </option>
                ))}
              </select>
            </EnterpriseField>
            <EnterpriseField label="Duration">
              <select
                value={minutes}
                onChange={(event) => setMinutes(Number(event.target.value))}
                className={ENTERPRISE_FIELD_CLASS}
              >
                {durations(choice.action.minutes).map((value) => (
                  <option key={value} value={value}>
                    {minutesLabel(value)}
                  </option>
                ))}
              </select>
            </EnterpriseField>
          </div>
          <p className="leading-6 text-slate-400">
            {choice.action.description} {choice.action.ends}
          </p>
          <EnterpriseField label="Reason" hint="The evidence. The administrator reads it before deciding.">
            <textarea
              rows={3}
              maxLength={1000}
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              className={ENTERPRISE_FIELD_CLASS}
            />
          </EnterpriseField>
        </>
      )}
    </FormDialog>
  );
}
