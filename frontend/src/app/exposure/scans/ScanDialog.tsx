"use client";

import { useState, type FormEvent } from "react";
import { TriangleAlert } from "lucide-react";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseButton,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseModal,
} from "@/components/enterprise";
import { errorMessage, sendJson } from "../api";
import { Notice } from "../components";
import { PROFILE_LABELS, parseTargetList } from "../format";
import type { ExposureScan, ExposureSettings, ScanProfile } from "../types";

const PROFILES: readonly ScanProfile[] = ["standard", "full_tcp", "config_audit", "udp", "discovery"];

/** Shared by the scan and schedule dialogs: profile, targets and exclusions. */
export function ScanScopeFields({
  profile,
  targets,
  exclusions,
  allowedNetworks,
  onChange,
}: {
  profile: ScanProfile;
  targets: string;
  exclusions: string;
  allowedNetworks: readonly string[];
  onChange: (changes: { profile?: ScanProfile; targets?: string; exclusions?: string }) => void;
}) {
  return (
    <>
      <EnterpriseField label="Profile" hint={PROFILE_LABELS[profile].detail} className="sm:col-span-2">
        <select
          value={profile}
          onChange={(event) => onChange({ profile: event.target.value as ScanProfile })}
          className={ENTERPRISE_FIELD_CLASS}
        >
          {PROFILES.map((value) => (
            <option key={value} value={value}>
              {PROFILE_LABELS[value].description}
            </option>
          ))}
        </select>
      </EnterpriseField>
      <EnterpriseField
        label="Targets"
        hint={
          allowedNetworks.length > 0
            ? `One per line or separated by commas: IPv4 addresses or networks such as 10.0.0.0/24. Allowed networks: ${allowedNetworks.join(", ")}.`
            : "One per line or separated by commas: IPv4 addresses or networks such as 10.0.0.0/24."
        }
      >
        <textarea
          value={targets}
          onChange={(event) => onChange({ targets: event.target.value })}
          rows={4}
          spellCheck={false}
          placeholder="10.0.0.0/24"
          className={`${ENTERPRISE_FIELD_CLASS} font-mono`}
        />
      </EnterpriseField>
      <EnterpriseField label="Exclusions" hint="Excluded hosts are listed in the inventory but never probed.">
        <textarea
          value={exclusions}
          onChange={(event) => onChange({ exclusions: event.target.value })}
          rows={4}
          spellCheck={false}
          placeholder="10.0.0.1"
          className={`${ENTERPRISE_FIELD_CLASS} font-mono`}
        />
      </EnterpriseField>
    </>
  );
}

export function ActiveScanWarning() {
  return (
    <Notice tone="warning" icon={<TriangleAlert aria-hidden="true" className="h-4 w-4" />}>
      An active scan sends traffic to every host in the targets. Scan only networks you are responsible for: some
      devices log, alert on or slow down under a scan.
    </Notice>
  );
}

/** Starts a manual scan. The API refuses targets outside the allowed networks and a fourth concurrent scan. */
export default function ScanDialog({
  settings,
  onClose,
  onStarted,
}: {
  settings: ExposureSettings | null;
  onClose: () => void;
  onStarted: (scan: ExposureScan | null) => void;
}) {
  const [profile, setProfile] = useState<ScanProfile>("standard");
  const [targets, setTargets] = useState(() => (settings?.default_targets ?? []).join("\n"));
  const [exclusions, setExclusions] = useState(() => (settings?.default_exclusions ?? []).join("\n"));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const targetList = parseTargetList(targets);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving || targetList.length === 0) return;

    try {
      setSaving(true);
      setError(null);
      const scan = await sendJson<ExposureScan>("/exposure/scans", "POST", {
        profile,
        targets: targetList,
        exclusions: parseTargetList(exclusions),
      });
      onStarted(scan);
    } catch (err) {
      setError(errorMessage(err));
      setSaving(false);
    }
  }

  return (
    <EnterpriseModal
      open
      title="New scan"
      description="The scan is queued and the worker runs it in the background. The inventory and the findings update when it ends."
      onClose={onClose}
      closeDisabled={saving}
      className="!w-[min(44rem,calc(100vw-2rem))]"
    >
      <form onSubmit={submit} className="space-y-4">
        <fieldset disabled={saving} className="grid min-w-0 gap-4 sm:grid-cols-2">
          <ScanScopeFields
            profile={profile}
            targets={targets}
            exclusions={exclusions}
            allowedNetworks={settings?.allowed_networks ?? []}
            onChange={(changes) => {
              if (changes.profile) setProfile(changes.profile);
              if (changes.targets !== undefined) setTargets(changes.targets);
              if (changes.exclusions !== undefined) setExclusions(changes.exclusions);
            }}
          />
        </fieldset>

        <ActiveScanWarning />

        {error && <EnterpriseErrorState title="The scan was not started" message={error} />}

        <div className="flex flex-wrap justify-end gap-2 border-t border-slate-800 pt-4">
          <EnterpriseButton onClick={onClose} disabled={saving}>
            Cancel
          </EnterpriseButton>
          <EnterpriseButton tone="primary" type="submit" disabled={saving || targetList.length === 0}>
            {saving ? "Starting..." : "Start scan"}
          </EnterpriseButton>
        </div>
      </form>
    </EnterpriseModal>
  );
}
