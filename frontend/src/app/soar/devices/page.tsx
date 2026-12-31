"use client";

import { useCallback, useEffect, useState } from "react";
import { MoreHorizontal, Plus } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseBadge,
  EnterpriseButton,
  EnterpriseConfirmationDialog,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseMenu,
  EnterprisePageHeader,
  EnterpriseSection,
  EnterpriseSkeleton,
  EnterpriseTextButton,
} from "@/components/enterprise";
import { usePolling } from "@/components/soar/usePolling";
import { errorMessage, getJson, sendJson } from "@/lib/api";
import { fetchCurrentUser, getStoredUser, type AuthUser } from "@/lib/auth";
import { relativeTime } from "@/lib/format";
import { SOC_TONE_CLASSES, cx, type SocTone } from "@/lib/semantic-styles";
import { SOAR_ACTIVITY_CHANGED, minutesLabel, type SoarDevice, type SoarDevices, type SoarSkill } from "@/lib/soar";
import { DeviceDialog, IdentityDialog, SetupDialog, SkillDialog } from "./DeviceDialogs";
import FindAddress from "./FindAddress";

type Dialog =
  | { kind: "add" }
  | { kind: "edit" | "identity" | "setup" | "delete"; device: SoarDevice }
  | { kind: "skill"; skill: SoarSkill };

const STATUSES: Record<SoarDevice["status"], { label: string; tone: SocTone }> = {
  NEW: { label: "Not checked yet", tone: "neutral" },
  CONFIRM: { label: "Confirm its key", tone: "warning" },
  OK: { label: "Connected", tone: "success" },
  ERROR: { label: "Not connected", tone: "danger" },
  CHANGED: { label: "Key changed", tone: "danger" },
};

function deviceFacts(device: SoarDevice) {
  return [
    device.address,
    device.facts.model ?? device.skill_title,
    device.facts.version,
    device.last_checked_at && `checked ${relativeTime(device.last_checked_at)}`,
    device.downloads_list &&
      device.actions_enabled &&
      (device.list_read_at ? `list read ${relativeTime(device.list_read_at)}` : "list never read"),
  ]
    .filter(Boolean)
    .join(" · ");
}

export default function SoarDevicesPage() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [data, setData] = useState<SoarDevices | null>(null);
  const [skills, setSkills] = useState<SoarSkill[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [deleting, setDeleting] = useState(false);

  const isAdmin = user?.role === "ADMIN";
  const checking =
    data?.executor.status === "OK" &&
    data.items.some((device) => device.enabled && (device.checking || device.status === "NEW"));

  useEffect(() => {
    fetchCurrentUser()
      .then(setUser)
      .catch(() => setUser(getStoredUser()));
  }, []);

  const load = useCallback(async () => {
    try {
      const [devices, skillList] = await Promise.all([
        getJson<SoarDevices>("/soar/devices"),
        getJson<{ items: SoarSkill[] }>("/soar/skills"),
      ]);
      setData(devices);
      setSkills(skillList.items);
      setError(null);
    } catch (err) {
      setError(errorMessage(err));
    }
  }, []);
  usePolling(load, checking);

  function changed() {
    window.dispatchEvent(new Event(SOAR_ACTIVITY_CHANGED));
    void load();
  }

  async function change(device: SoarDevice, method: "POST" | "PATCH" | "DELETE", path = "", body?: unknown) {
    try {
      const saved = await sendJson<SoarDevice>(`/soar/devices/${device.id}${path}`, method, body);
      setError(null);
      changed();
      return saved;
    } catch (err) {
      setError(errorMessage(err));
      return null;
    }
  }

  async function allowActions(device: SoarDevice) {
    const saved = await change(device, "PATCH", "", { actions_enabled: !device.actions_enabled });
    // The router needs the list and its rules before it can act.
    if (saved?.actions_enabled && saved.downloads_list) setDialog({ kind: "setup", device: saved });
  }

  async function confirmDelete(device: SoarDevice) {
    setDeleting(true);
    await change(device, "DELETE");
    setDeleting(false);
    setDialog(null);
  }

  return (
    <AppShell>
      <EnterprisePageHeader
        title="SOAR devices"
        description="Routers, switches and firewalls the SOC can read, and what it may do on them after an approval."
        primaryAction={
          isAdmin && (
            <EnterpriseButton
              tone="primary"
              icon={<Plus aria-hidden="true" className="h-4 w-4" />}
              disabled={!skills?.some((skill) => skill.enabled)}
              onClick={() => setDialog({ kind: "add" })}
            >
              Add device
            </EnterpriseButton>
          )
        }
      />

      <div className="space-y-6">
        {error && <EnterpriseErrorState title="SOAR devices" message={error} onRetry={load} />}
        {data && data.items.length > 0 && data.executor.status !== "OK" && (
          <EnterpriseErrorState
            title="The SOAR executor is not running"
            message={`${
              data.executor.last_seen_at
                ? `It last worked ${relativeTime(data.executor.last_seen_at)}.`
                : "It has never started."
            } It is the only service that talks to the devices: start ai-soc-soar-executor on the SOC host.`}
          />
        )}

        <EnterpriseSection title="Devices">
          {data === null ? (
            !error && <EnterpriseSkeleton label="Loading devices" />
          ) : data.items.length === 0 ? (
            <EnterpriseEmptyState
              title="No device yet"
              description={
                isAdmin
                  ? "Add a device to let the SOC read it. It cannot change anything until you allow actions."
                  : "An administrator adds the devices."
              }
            />
          ) : (
            <ul className="divide-y divide-slate-800">
              {data.items.map((device) => {
                const status = device.enabled ? STATUSES[device.status] : { label: "Off", tone: "neutral" as const };
                const asksKey = device.enabled && ["CONFIRM", "CHANGED"].includes(device.status);

                return (
                  <li
                    key={device.id}
                    className="flex flex-col gap-3 py-4 first:pt-0 last:pb-0 md:flex-row md:items-start md:justify-between"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-slate-100">{device.name}</span>
                        <EnterpriseBadge tone={status.tone} size="compact">
                          {device.checking && data.executor.status === "OK" ? "Checking..." : status.label}
                        </EnterpriseBadge>
                        <EnterpriseBadge tone={device.actions_enabled ? "primary" : "neutral"} size="compact">
                          {device.actions_enabled ? "Actions allowed" : "Read only"}
                        </EnterpriseBadge>
                      </div>
                      <p className="break-words text-xs leading-5 text-slate-500">{deviceFacts(device)}</p>
                      {device.enabled && device.status_detail && (
                        <p className={cx("max-w-3xl text-sm leading-6", SOC_TONE_CLASSES[status.tone].text)}>
                          {device.status_detail}
                        </p>
                      )}
                    </div>
                    <div className="flex shrink-0 flex-wrap gap-2">
                      {isAdmin && asksKey && (
                        <EnterpriseButton
                          tone="primary"
                          size="xs"
                          onClick={() => setDialog({ kind: "identity", device })}
                        >
                          Review key
                        </EnterpriseButton>
                      )}
                      {isAdmin && (
                        <EnterpriseButton size="xs" onClick={() => setDialog({ kind: "setup", device })}>
                          Connect
                        </EnterpriseButton>
                      )}
                      <EnterpriseButton
                        size="xs"
                        disabled={!device.enabled || device.checking}
                        onClick={() => void change(device, "POST", "/check")}
                      >
                        Check
                      </EnterpriseButton>
                      {isAdmin && (
                        <EnterpriseMenu
                          label="More"
                          icon={<MoreHorizontal aria-hidden="true" className="h-3.5 w-3.5" />}
                          items={[
                            {
                              label: device.actions_enabled ? "Make read only" : "Allow actions",
                              hint: device.actions_enabled
                                ? "New actions are refused. Those in force end normally."
                                : "Every action still needs an approval.",
                              onSelect: () => void allowActions(device),
                            },
                            { label: "Edit", onSelect: () => setDialog({ kind: "edit", device }) },
                            {
                              label: device.enabled ? "Switch off" : "Switch on",
                              hint: device.enabled ? "The SOC stops talking to it." : undefined,
                              onSelect: () => void change(device, "PATCH", "", { enabled: !device.enabled }),
                            },
                            { label: "Delete", onSelect: () => setDialog({ kind: "delete", device }) },
                          ]}
                        />
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </EnterpriseSection>

        {data?.items.some((device) => device.enabled && device.status === "OK") && <FindAddress />}

        <EnterpriseSection
          title="Skills"
          description="What the SOC can do on each type of device. Every action ends by itself."
        >
          {skills === null ? (
            !error && <EnterpriseSkeleton label="Loading skills" />
          ) : (
            <ul className="divide-y divide-slate-800">
              {skills.map((skill) => (
                <li key={skill.key} className="space-y-1 py-4 first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium text-slate-100">{skill.title}</span>
                    <EnterpriseBadge tone={skill.enabled ? "success" : "neutral"} size="compact">
                      {skill.enabled ? "On" : "Off"}
                    </EnterpriseBadge>
                    {!skill.tested_on && (
                      <EnterpriseBadge tone="warning" size="compact">
                        Not tested on a real device
                      </EnterpriseBadge>
                    )}
                  </div>
                  <p className="max-w-3xl text-sm leading-6 text-slate-300">{skill.description}</p>
                  {skill.actions.map((action) => (
                    <p key={action.key} className="max-w-3xl text-sm leading-6 text-slate-400">
                      <span className="text-slate-200">{action.title}</span>, from {minutesLabel(action.minutes.min)} to{" "}
                      {minutesLabel(action.minutes.max)}, at most {action.max_active} at a time. {action.ends}
                    </p>
                  ))}
                  <p className="text-xs leading-5 text-slate-500">
                    {skill.tested_on && `Tested on ${skill.tested_on}. `}
                    {!skill.enabled && `To turn it on, add ${skill.key} to SOAR_ENABLED_SKILLS on the SOC host. `}
                  </p>
                  <EnterpriseTextButton onClick={() => setDialog({ kind: "skill", skill })}>
                    Read the instructions for the AI
                  </EnterpriseTextButton>
                </li>
              ))}
            </ul>
          )}
        </EnterpriseSection>

        <EnterpriseSection
          title="Protected addresses"
          description="No action may touch them. The SOC finds its own gateway, DNS servers and devices; add the others to SOAR_PROTECTED_TARGETS on the SOC host."
        >
          {data?.protected_error && (
            <EnterpriseErrorState title="Every action is refused" message={data.protected_error} />
          )}
          {data && !data.protected_error && (
            <ul className="grid gap-x-8 gap-y-1 text-sm leading-6 sm:grid-cols-2">
              {data.protected.map((item) => (
                <li key={`${item.network}-${item.reason}`} className="break-words">
                  <span className="font-mono text-slate-200">{item.network}</span>{" "}
                  <span className="text-slate-500">{item.reason}</span>
                </li>
              ))}
            </ul>
          )}
        </EnterpriseSection>
      </div>

      {(dialog?.kind === "add" || dialog?.kind === "edit") && (
        <DeviceDialog
          device={dialog.kind === "edit" ? dialog.device : null}
          skills={skills ?? []}
          onClose={() => setDialog(null)}
          onSaved={changed}
        />
      )}
      {dialog?.kind === "identity" && (
        <IdentityDialog device={dialog.device} onClose={() => setDialog(null)} onSaved={changed} />
      )}
      {dialog?.kind === "setup" && <SetupDialog device={dialog.device} onClose={() => setDialog(null)} />}
      {dialog?.kind === "skill" && <SkillDialog skill={dialog.skill} onClose={() => setDialog(null)} />}
      <EnterpriseConfirmationDialog
        open={dialog?.kind === "delete"}
        title={dialog?.kind === "delete" ? `Delete ${dialog.device.name}?` : "Delete device?"}
        description="The SOC forgets the device. On the device nothing changes: remove there what the setup added."
        confirmLabel="Delete"
        busy={deleting}
        onConfirm={() => (dialog?.kind === "delete" ? confirmDelete(dialog.device) : undefined)}
        onCancel={() => setDialog(null)}
      />
    </AppShell>
  );
}
