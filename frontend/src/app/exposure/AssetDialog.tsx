"use client";

import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import Link from "next/link";
import { CheckCircle2 } from "lucide-react";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseBadge,
  EnterpriseButton,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseModal,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { formatDateTime, relativeTime } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TABLE_CLASSES, cx } from "@/lib/semantic-styles";
import { errorMessage, getJson, sendJson } from "./api";
import {
  AssetSourceBadges,
  CvssBadge,
  DialogSection,
  FactGrid,
  FindingStatusBadge,
  KevBadge,
  Notice,
  RiskLabel,
  type Fact,
} from "./components";
import { CRITICALITY_VALUES, criticalityLabel, plural } from "./format";
import type { AssetDetail, AssetUpdate, Criticality, ExposureAsset, ExposureFinding } from "./types";

type AssetForm = {
  label: string;
  criticality: Criticality;
  notes: string;
  excluded: boolean;
};

const FINDINGS_SHOWN = 12;

function formFromAsset(asset: ExposureAsset): AssetForm {
  return {
    label: asset.label ?? "",
    criticality: asset.criticality,
    notes: asset.notes ?? "",
    excluded: asset.excluded,
  };
}

function seen(value: string | null | undefined, never = "Never") {
  if (!value) return never;
  const relative = relativeTime(value);
  return relative ? `${relative} · ${formatDateTime(value)}` : formatDateTime(value);
}

function sortFindings(findings: ExposureFinding[]) {
  return [...findings].sort((a, b) => {
    const openA = a.status === "OPEN" ? 0 : 1;
    const openB = b.status === "OPEN" ? 0 : 1;
    return openA - openB || b.risk_score - a.risk_score;
  });
}

/** Everything known about one asset, with the fields an analyst can describe. */
export default function AssetDialog({
  assetId,
  canOperate,
  isAdmin,
  onClose,
  onSaved,
}: {
  assetId: number;
  canOperate: boolean;
  isAdmin: boolean;
  onClose: () => void;
  onSaved?: (asset: ExposureAsset) => void;
}) {
  const [detail, setDetail] = useState<AssetDetail | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [form, setForm] = useState<AssetForm | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const load = useCallback(async () => {
    try {
      setLoadError(null);
      const data = await getJson<AssetDetail>(`/exposure/assets/${assetId}`);
      setDetail(data);
      setForm(formFromAsset(data.asset));
    } catch (err) {
      setLoadError(errorMessage(err));
    }
  }, [assetId]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void load();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [load]);

  const asset = detail?.asset ?? null;
  const baseline = useMemo(() => (asset ? formFromAsset(asset) : null), [asset]);
  const changes = useMemo<AssetUpdate>(() => {
    if (!form || !baseline) return {};

    const next: AssetUpdate = {};
    if (form.label.trim() !== baseline.label) next.label = form.label.trim() || null;
    if (form.criticality !== baseline.criticality) next.criticality = form.criticality;
    if (form.notes.trim() !== baseline.notes) next.notes = form.notes.trim() || null;
    if (isAdmin && form.excluded !== baseline.excluded) next.excluded = form.excluded;
    return next;
  }, [baseline, form, isAdmin]);
  const dirty = Object.keys(changes).length > 0;

  const openServices = useMemo(
    () => (detail?.services ?? []).filter((service) => service.is_open),
    [detail?.services]
  );
  const closedServices = (detail?.services.length ?? 0) - openServices.length;
  const findings = useMemo(() => sortFindings(detail?.findings ?? []), [detail?.findings]);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canOperate || !dirty || saving) return;

    try {
      setSaving(true);
      setSaveError(null);
      setSaved(false);
      const updated = await sendJson<ExposureAsset>(`/exposure/assets/${assetId}`, "PATCH", changes);
      if (updated) {
        setDetail((current) => (current ? { ...current, asset: updated } : current));
        setForm(formFromAsset(updated));
        onSaved?.(updated);
      } else {
        await load();
      }
      setSaved(true);
    } catch (err) {
      setSaveError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  }

  const facts: Fact[] = asset
    ? [
        { label: "IP address", value: asset.ip, mono: true },
        { label: "MAC address", value: asset.mac ?? "-", mono: Boolean(asset.mac) },
        { label: "Vendor", value: asset.vendor ?? "-" },
        { label: "Hostname", value: asset.hostname ?? "-" },
        {
          label: "Operating system",
          value: asset.os_name
            ? `${asset.os_name}${asset.os_accuracy ? ` (${asset.os_accuracy}% match)` : ""}`
            : "-",
        },
        {
          label: "Wazuh agent",
          value: asset.wazuh_agent_id
            ? `${asset.wazuh_agent_name ?? "Agent"} · ID ${asset.wazuh_agent_id}`
            : "No agent",
        },
        { label: "Seen by", value: <AssetSourceBadges sources={asset.sources} /> },
        ...(!canOperate ? [{ label: "Criticality", value: criticalityLabel(asset.criticality) }] : []),
        { label: "First seen", value: seen(asset.first_seen, "-") },
        { label: "Last seen", value: seen(asset.last_seen, "-") },
        { label: "Last scanned", value: seen(asset.last_scanned_at, "Never scanned") },
        { label: "Last seen by Suricata", value: seen(asset.last_passive_at) },
        ...(!canOperate && asset.notes ? [{ label: "Notes", value: asset.notes, wide: true }] : []),
      ]
    : [];

  return (
    <EnterpriseModal
      open
      title={asset?.name ?? "Asset"}
      description={
        asset
          ? [asset.ip, asset.vendor, asset.excluded ? "Excluded from port and service scans" : null]
              .filter(Boolean)
              .join(" · ")
          : undefined
      }
      onClose={onClose}
      closeDisabled={saving}
      className="!w-[min(52rem,calc(100vw-2rem))]"
    >
      {loadError ? (
        <EnterpriseErrorState title="The asset could not be loaded" message={loadError} onRetry={load} />
      ) : !asset || !form ? (
        <EnterpriseSkeleton label="Loading asset" rows={6} />
      ) : (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center gap-3">
            {asset.open_findings > 0 ? (
              <RiskLabel band={asset.risk_band} score={asset.risk_score} />
            ) : (
              <span className="text-sm text-slate-400">No open findings</span>
            )}
            {asset.open_findings > 0 && (
              <span className="text-sm text-slate-400">{plural(asset.open_findings, "open finding")}</span>
            )}
            {asset.kev_findings > 0 && (
              <EnterpriseBadge tone="critical" size="compact">
                {plural(asset.kev_findings, "known exploited", "known exploited")}
              </EnterpriseBadge>
            )}
            {asset.excluded && (
              <EnterpriseBadge tone="muted" size="compact">
                Not scanned
              </EnterpriseBadge>
            )}
          </div>

          <FactGrid facts={facts} />

          <DialogSection title={`Open services (${openServices.length})`}>
            {openServices.length === 0 ? (
              <p className="text-sm text-slate-500">
                {asset.last_scanned_at
                  ? "The last scan found no open port."
                  : "Not scanned yet: a standard scan lists the open ports and services."}
              </p>
            ) : (
              <div className={cx(SOC_CONTROL_CLASSES.panel, "overflow-x-auto")}>
                <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[560px]")}>
                  <colgroup>
                    <col className="w-[7rem]" />
                    <col className="w-[8rem]" />
                    <col />
                    <col className="w-[14rem]" />
                  </colgroup>
                  <thead className={SOC_TABLE_CLASSES.head}>
                    <tr>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Port</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Service</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Product and version</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>CPE</th>
                    </tr>
                  </thead>
                  <tbody className={SOC_TABLE_CLASSES.body}>
                    {openServices.map((service) => (
                      <tr key={service.id}>
                        <td className={cx(SOC_TABLE_CLASSES.cell, "py-2 font-mono text-[13px]")}>
                          {service.port}/{service.protocol}
                        </td>
                        <td className={cx(SOC_TABLE_CLASSES.cell, "py-2 break-words")}>
                          {service.service_name ?? "-"}
                        </td>
                        <td className={cx(SOC_TABLE_CLASSES.cell, "py-2 break-words")}>
                          {[service.product, service.version].filter(Boolean).join(" ") || "-"}
                          {service.extra_info && (
                            <span className={SOC_TABLE_CLASSES.secondary}>{service.extra_info}</span>
                          )}
                        </td>
                        <td className={cx(SOC_TABLE_CLASSES.cell, "py-2 break-all font-mono text-xs text-slate-400")}>
                          {service.cpes.length > 0 ? service.cpes.join(" ") : "-"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {closedServices > 0 && (
              <p className="mt-2 text-xs text-slate-500">
                {plural(closedServices, "service")} seen earlier {closedServices === 1 ? "is" : "are"} now closed.
              </p>
            )}
          </DialogSection>

          <DialogSection
            title={`Findings (${findings.length})`}
            actions={
              findings.length > 0 ? (
                <Link
                  href={`/exposure/findings?asset_id=${asset.id}`}
                  className={cx("rounded-sm text-sm font-medium text-cyan-400 hover:text-cyan-300", SOC_CONTROL_CLASSES.focus)}
                >
                  Open in Findings
                </Link>
              ) : undefined
            }
          >
            {findings.length === 0 ? (
              <p className="text-sm text-slate-500">
                No known vulnerability. Findings come from the Wazuh agent and from the services a scan identifies.
              </p>
            ) : (
              <ul className="divide-y divide-slate-800">
                {findings.slice(0, FINDINGS_SHOWN).map((finding) => (
                  <li
                    key={finding.id}
                    className="grid grid-cols-[7.5rem_minmax(0,1fr)_auto] items-center gap-3 py-2"
                  >
                    <RiskLabel band={finding.risk_band} score={finding.risk_score} />
                    <span className="min-w-0">
                      <span className="flex items-center gap-2">
                        <span className="font-mono text-[13px] text-slate-100">{finding.cve_id}</span>
                        <KevBadge finding={finding} />
                      </span>
                      <span className="block truncate text-xs text-slate-500">
                        {[finding.package_name, finding.package_version].filter(Boolean).join(" ") ||
                          finding.title ||
                          "-"}
                      </span>
                    </span>
                    <span className="flex items-center gap-2">
                      <CvssBadge finding={finding} />
                      <FindingStatusBadge status={finding.status} />
                    </span>
                  </li>
                ))}
              </ul>
            )}
            {findings.length > FINDINGS_SHOWN && (
              <p className="mt-2 text-xs text-slate-500">
                {plural(findings.length - FINDINGS_SHOWN, "more finding")} in the Findings list.
              </p>
            )}
          </DialogSection>

          {canOperate && (
            <DialogSection title="Description">
              <form onSubmit={save} className="space-y-4">
                <fieldset disabled={saving} className="grid min-w-0 gap-4 sm:grid-cols-2">
                  <EnterpriseField label="Label" hint="A name for people; the hostname or IP is used when empty.">
                    <input
                      value={form.label}
                      maxLength={120}
                      onChange={(event) => setForm({ ...form, label: event.target.value })}
                      placeholder={asset.hostname ?? asset.ip}
                      className={ENTERPRISE_FIELD_CLASS}
                    />
                  </EnterpriseField>
                  <EnterpriseField label="Criticality" hint="How much the asset matters: it weighs on the risk of every finding.">
                    <select
                      value={form.criticality}
                      onChange={(event) =>
                        setForm({ ...form, criticality: event.target.value as Criticality })
                      }
                      className={ENTERPRISE_FIELD_CLASS}
                    >
                      {CRITICALITY_VALUES.map((value) => (
                        <option key={value} value={value}>
                          {criticalityLabel(value)}
                        </option>
                      ))}
                    </select>
                  </EnterpriseField>
                  <EnterpriseField label="Notes" className="sm:col-span-2">
                    <textarea
                      value={form.notes}
                      maxLength={2000}
                      rows={3}
                      onChange={(event) => setForm({ ...form, notes: event.target.value })}
                      placeholder="Owner, location, why it is exposed..."
                      className={ENTERPRISE_FIELD_CLASS}
                    />
                  </EnterpriseField>
                  {isAdmin && (
                    <label className="flex items-start gap-2.5 text-sm text-slate-300 sm:col-span-2">
                      <input
                        type="checkbox"
                        checked={form.excluded}
                        onChange={(event) => setForm({ ...form, excluded: event.target.checked })}
                        className="mt-1 h-4 w-4"
                      />
                      <span>
                        Exclude from port and service scans
                        <span className="block text-xs leading-5 text-slate-500">
                          The asset stays in the inventory and keeps its agent findings, but scans never probe it.
                        </span>
                      </span>
                    </label>
                  )}
                </fieldset>

                {saveError && <EnterpriseErrorState title="The asset was not saved" message={saveError} />}
                {saved && !dirty && !saveError && (
                  <Notice tone="success" icon={<CheckCircle2 aria-hidden="true" className="h-4 w-4" />}>
                    Saved.
                  </Notice>
                )}

                <div className="flex flex-wrap justify-end gap-2 border-t border-slate-800 pt-4">
                  {dirty && (
                    <EnterpriseButton tone="ghost" onClick={() => setForm(baseline)} disabled={saving}>
                      Undo changes
                    </EnterpriseButton>
                  )}
                  <EnterpriseButton onClick={onClose} disabled={saving}>
                    Close
                  </EnterpriseButton>
                  <EnterpriseButton tone="primary" type="submit" disabled={saving || !dirty}>
                    {saving ? "Saving..." : "Save"}
                  </EnterpriseButton>
                </div>
              </form>
            </DialogSection>
          )}
        </div>
      )}
    </EnterpriseModal>
  );
}
