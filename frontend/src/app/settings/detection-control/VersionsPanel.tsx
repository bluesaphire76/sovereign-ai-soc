"use client";

import type { ReactNode } from "react";
import {
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseModal,
  EnterpriseQuickFilters,
  EnterpriseSection,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { formatDateTime } from "@/lib/format";
import { SOC_TABLE_CLASSES, cx } from "@/lib/semantic-styles";
import {
  CONFIG_DOMAINS,
  CONFIG_DOMAIN_LABELS,
  type ConfigDomain,
  type ManagedRule,
  type ValidationResult,
} from "./entries";
import {
  DialogSection,
  DiffSummary,
  FactGrid,
  StatusText,
  TechnicalDetails,
  ValidationSummary,
  countLabel,
  diffCountsText,
  plainLabel,
  validationLabel,
  type ConfigDiff,
} from "./shared";

export type ConfigVersion = {
  id: number;
  config_domain: ConfigDomain;
  version_number: number;
  status: string;
  config_checksum: string;
  checksum_short: string | null;
  created_at: string | null;
  created_by: string | null;
  created_reason: string | null;
  activated_at: string | null;
  activated_by: string | null;
  validation_status: string | null;
  validation_errors: string[];
  validation_warnings: string[];
  diff_summary: ConfigDiff | null;
  rollback_of_version_id: number | null;
  source_identifier: string | null;
  requires_restart: boolean;
  affected_services: string[];
  config_payload?: { items: ManagedRule[] };
};

export type ConfigValidationResult = ValidationResult & {
  requires_restart: boolean;
  affected_services: string[];
};

function byLine(date: string | null, actor: string | null) {
  return `${formatDateTime(date)}${actor ? ` by ${actor}` : ""}`;
}

function restartLabel(version: Pick<ConfigVersion, "requires_restart" | "affected_services">) {
  return version.requires_restart ? version.affected_services.join(", ") || "Required" : "Not needed";
}

export default function VersionsPanel({
  activeVersion,
  canApply,
  canValidate,
  diff,
  domain,
  history,
  proposedCount,
  running,
  validation,
  onApply,
  onChangeDomain,
  onDiff,
  onRollback,
  onValidate,
  onViewVersion,
}: {
  activeVersion: ConfigVersion | null;
  canApply: boolean;
  canValidate: boolean;
  diff: ConfigDiff | null;
  domain: ConfigDomain;
  /** null while the versions of the selected area are loading. */
  history: ConfigVersion[] | null;
  proposedCount: number;
  running: boolean;
  validation: ConfigValidationResult | null;
  onApply: () => void;
  onChangeDomain: (domain: ConfigDomain) => void;
  onDiff: () => void;
  onRollback: (version: ConfigVersion) => void;
  onValidate: () => void;
  onViewVersion: (version: ConfigVersion) => void;
}) {
  const applyEnabled = Boolean(canApply && validation?.valid && diff);
  const domainLabel = CONFIG_DOMAIN_LABELS[domain].toLowerCase();

  return (
    <div className="space-y-5">
      <EnterpriseQuickFilters
        label="Configuration area"
        items={CONFIG_DOMAINS.map((id) => ({ id, label: CONFIG_DOMAIN_LABELS[id] }))}
        value={domain}
        onChange={onChangeDomain}
      />

      {history === null ? (
        <EnterpriseSection>
          <EnterpriseSkeleton label="Loading versions" rows={4} />
        </EnterpriseSection>
      ) : (
        <>
          <EnterpriseSection
            title={activeVersion ? `Version ${activeVersion.version_number} is active` : "No active version yet"}
            description={activeVersion?.created_reason || undefined}
          >
            {activeVersion ? (
              <FactGrid
                className="lg:!grid-cols-4"
                facts={[
                  { label: "Activated", value: byLine(activeVersion.activated_at, activeVersion.activated_by) },
                  { label: "Validation", value: validationLabel(activeVersion.validation_status) },
                  { label: "Restart needed to take effect", value: restartLabel(activeVersion) },
                  {
                    label: "Checksum",
                    value: <span className="font-mono text-[13px]">{activeVersion.checksum_short || "-"}</span>,
                  },
                ]}
              />
            ) : (
              <p className="text-sm text-slate-500">
                Apply the managed entries to create the first version.
              </p>
            )}
          </EnterpriseSection>

          {canValidate && (
            <EnterpriseSection
              title="Apply a new version"
              description={
                proposedCount > 0
                  ? `The new version will contain ${countLabel(proposedCount, "managed entry", "managed entries")} for ${domainLabel}.`
                  : `There are no managed entries for ${domainLabel}: a new version would be empty.`
              }
            >
              <ol className="grid gap-6 lg:grid-cols-3">
                <Step
                  number={1}
                  title="Validate"
                  action={
                    <EnterpriseButton size="xs" onClick={onValidate} disabled={!canValidate || running}>
                      {validation ? "Validate again" : "Validate"}
                    </EnterpriseButton>
                  }
                >
                  {validation ? (
                    <div className="space-y-2">
                      <ValidationSummary
                        valid={validation.valid}
                        severity={validation.severity}
                        errors={validation.messages}
                        warnings={validation.warnings}
                      />
                      <p className="text-slate-500">
                        {validation.requires_restart
                          ? `Needs a restart of ${validation.affected_services.join(", ")}.`
                          : "No restart needed."}
                      </p>
                    </div>
                  ) : (
                    <p className="text-slate-500">Checks every entry. Changes nothing.</p>
                  )}
                </Step>

                <Step
                  number={2}
                  title="Preview changes"
                  action={
                    <EnterpriseButton size="xs" onClick={onDiff} disabled={!canValidate || running}>
                      {diff ? "Preview again" : "Preview"}
                    </EnterpriseButton>
                  }
                >
                  {diff ? (
                    <DiffSummary diff={diff} />
                  ) : (
                    <p className="text-slate-500">Compares the entries with the active version.</p>
                  )}
                </Step>

                <Step
                  number={3}
                  title="Apply"
                  action={
                    canApply ? (
                      <EnterpriseButton
                        size="xs"
                        tone="primary"
                        onClick={onApply}
                        disabled={!applyEnabled || running}
                      >
                        Apply version
                      </EnterpriseButton>
                    ) : null
                  }
                >
                  <p className="text-slate-500">
                    {!canApply
                      ? "Only an administrator can apply a version."
                      : applyEnabled
                        ? "Makes this the active version. You give a reason first."
                        : "Available after a passed validation and a preview."}
                  </p>
                </Step>
              </ol>
            </EnterpriseSection>
          )}

          <EnterpriseSection title="History">
            <VersionHistoryTable
              canApply={canApply}
              history={history}
              running={running}
              onRollback={onRollback}
              onViewVersion={onViewVersion}
            />
          </EnterpriseSection>
        </>
      )}
    </div>
  );
}

function Step({
  number,
  title,
  action,
  children,
}: {
  number: number;
  title: string;
  action: ReactNode;
  children: ReactNode;
}) {
  return (
    <li className="min-w-0">
      <div className="mb-2 flex min-h-8 items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-slate-100">
          {number}. {title}
        </h3>
        {action}
      </div>
      <div className="border-t border-slate-800 pt-3 text-sm leading-6">{children}</div>
    </li>
  );
}

function VersionHistoryTable({
  canApply,
  history,
  running,
  onRollback,
  onViewVersion,
}: {
  canApply: boolean;
  history: ConfigVersion[];
  running: boolean;
  onRollback: (version: ConfigVersion) => void;
  onViewVersion: (version: ConfigVersion) => void;
}) {
  if (history.length === 0) {
    return <EnterpriseEmptyState title="No versions yet" />;
  }

  return (
    <div className="relative -mx-5 -mb-5 overflow-x-auto border-t border-slate-800">
      <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[860px]")}>
        <colgroup>
          <col className="w-[16%]" />
          <col className="w-[19%]" />
          <col className="w-[19%]" />
          <col className="w-[26%]" />
          <col className="w-[20%]" />
        </colgroup>
        <thead className={SOC_TABLE_CLASSES.head}>
          <tr>
            <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>Version</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Created</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Activated</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Reason</th>
            <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody className={SOC_TABLE_CLASSES.body}>
          {history.map((version) => (
            <tr key={version.id} className={SOC_TABLE_CLASSES.row}>
              <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5")}>
                <StatusText
                  tone={
                    version.status === "ACTIVE"
                      ? "success"
                      : version.status === "FAILED_VALIDATION"
                        ? "danger"
                        : "neutral"
                  }
                >
                  v{version.version_number} · {versionStatusLabel(version.status)}
                </StatusText>
                <span className={cx(SOC_TABLE_CLASSES.secondary, "pl-4")}>
                  Validation: {validationLabel(version.validation_status).toLowerCase()}
                </span>
              </td>
              <td className={SOC_TABLE_CLASSES.cell}>
                {formatDateTime(version.created_at)}
                <span className={SOC_TABLE_CLASSES.secondary}>{version.created_by || "-"}</span>
              </td>
              <td className={SOC_TABLE_CLASSES.cell}>
                {formatDateTime(version.activated_at)}
                <span className={SOC_TABLE_CLASSES.secondary}>{version.activated_by || "-"}</span>
              </td>
              <td className={cx(SOC_TABLE_CLASSES.cell, "break-words text-slate-400")}>
                {version.created_reason || "-"}
              </td>
              <td className={cx(SOC_TABLE_CLASSES.cell, "pr-5")}>
                <div className="flex flex-wrap justify-end gap-2">
                  {canApply && version.status !== "ACTIVE" && (
                    <EnterpriseButton
                      size="xs"
                      onClick={() => onRollback(version)}
                      disabled={running}
                      ariaLabel={`Roll back to version ${version.version_number}`}
                    >
                      Roll back
                    </EnterpriseButton>
                  )}
                  <EnterpriseButton
                    size="xs"
                    onClick={() => onViewVersion(version)}
                    disabled={running}
                    ariaLabel={`Details of version ${version.version_number}`}
                  >
                    Details
                  </EnterpriseButton>
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function versionStatusLabel(status: string) {
  return status === "SUPERSEDED" ? "Replaced" : plainLabel(status);
}

export function VersionDetailsDialog({
  version,
  onClose,
}: {
  version: ConfigVersion;
  onClose: () => void;
}) {
  const payloadItems = version.config_payload?.items || [];

  return (
    <EnterpriseModal
      open
      title={`Version ${version.version_number}`}
      description={CONFIG_DOMAIN_LABELS[version.config_domain]}
      onClose={onClose}
      className="!w-[min(48rem,calc(100vw-2rem))]"
    >
      <div className="space-y-4 py-1">
        <FactGrid
          facts={[
            { label: "Status", value: versionStatusLabel(version.status) },
            { label: "Created", value: byLine(version.created_at, version.created_by) },
            { label: "Activated", value: byLine(version.activated_at, version.activated_by) },
            { label: "Restart needed to take effect", value: restartLabel(version) },
            {
              label: "Restores an earlier version",
              value: version.rollback_of_version_id ? `Yes, record #${version.rollback_of_version_id}` : "No",
            },
            {
              label: "Checksum",
              value: <span className="font-mono text-[13px]">{version.checksum_short || "-"}</span>,
            },
            { label: "Reason", value: version.created_reason || "-", wide: true },
          ]}
        />

        <DialogSection title="Validation">
          {version.validation_status ? (
            <ValidationSummary
              valid={version.validation_status !== "ERROR" && version.validation_errors.length === 0}
              severity={version.validation_status}
              errors={version.validation_errors}
              warnings={version.validation_warnings}
            />
          ) : (
            <p className="text-sm text-slate-500">Not recorded.</p>
          )}
        </DialogSection>

        <DialogSection title="Changes from the version before">
          {version.diff_summary?.summary ? (
            <p className="text-sm">{diffCountsText(version.diff_summary.summary)}.</p>
          ) : (
            <p className="text-sm text-slate-500">This is a baseline, or no changes were recorded.</p>
          )}
        </DialogSection>

        <TechnicalDetails title={`Entries in this version (${payloadItems.length})`}>
          {payloadItems.length > 0 ? (
            <ul className="max-h-72 divide-y divide-slate-800 overflow-auto text-sm">
              {payloadItems.map((item) => (
                <li key={item.id} className="py-1.5">
                  {item.name}
                  <span className="block text-xs text-slate-500">{plainLabel(item.type)}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-slate-500">This version has no entries.</p>
          )}
        </TechnicalDetails>
      </div>
    </EnterpriseModal>
  );
}
