"use client";

import type { ReactNode } from "react";
import { EnterpriseButton, EnterpriseErrorState, EnterpriseModal } from "@/components/enterprise";
import { formatDateTime } from "@/lib/format";
import type { SocTone } from "@/lib/semantic-styles";
import {
  entryStatusTone,
  entryTypeLine,
  matcherKindLabel,
  storedValidation,
  type EntryRow,
  type ManagedRule,
} from "./entries";
import {
  DialogSection,
  FactGrid,
  JsonBlock,
  Notice,
  StatusText,
  TechnicalDetails,
  ValidationSummary,
  plainLabel,
  type Fact,
} from "./shared";

function changeFact(row: EntryRow): string {
  if (row.rule) {
    return row.rule.type === "NOISE_SUPPRESSION" || row.rule.type === "EXCEPTION"
      ? "Apply a new version: the worker then uses it, without a restart"
      : "Record only: make the same change in Wazuh or Suricata";
  }

  return row.item?.requires_reload ? "Needs a reload" : "No reload needed";
}

/** Everything known about one entry, with the actions that only an administrator has. */
export default function EntryDetailsDialog({
  row,
  canWrite,
  saving,
  error,
  notice,
  advisory,
  onClose,
  onEdit,
  onValidate,
  onToggle,
  onArchive,
}: {
  row: EntryRow;
  canWrite: boolean;
  saving: boolean;
  error: string | null;
  notice: { text: string; tone: SocTone } | null;
  advisory: ReactNode;
  onClose: () => void;
  onEdit: (row: EntryRow) => void;
  onValidate: (rule: ManagedRule) => void;
  onToggle: (rule: ManagedRule, enabled: boolean) => void;
  onArchive: (rule: ManagedRule) => void;
}) {
  const { item, rule } = row;
  const validation = rule ? storedValidation(rule) : null;
  const description = rule?.description || item?.description;
  const facts: Fact[] = [
    {
      label: "Status",
      value: (
        <StatusText tone={entryStatusTone(row)}>
          {plainLabel(row.status)}
          {rule && !rule.enabled && rule.status !== "DISABLED" ? " (disabled)" : ""}
        </StatusText>
      ),
    },
    { label: "Scope", value: row.scope || "-" },
    { label: "Origin", value: rule ? "Managed here" : "Discovered" },
    ...(rule
      ? [
          {
            label: `Matches (${matcherKindLabel(rule.matcher_kind).toLowerCase()})`,
            value: <span className="whitespace-pre-wrap font-mono text-[13px]">{rule.matcher_value}</span>,
            wide: true,
          },
        ]
      : [{ label: "Applies to", value: item?.target || "-", wide: true }]),
    ...(description && description !== row.name
      ? [{ label: "Description", value: description, wide: true }]
      : []),
    { label: "Reason", value: rule?.reason || item?.reason || "-", wide: true },
    { label: "After a change", value: changeFact(row) },
    ...(rule
      ? [
          { label: "Owner", value: rule.owner || "-" },
          {
            label: "Created",
            value: `${formatDateTime(rule.created_at)}${rule.created_by ? ` by ${rule.created_by}` : ""}`,
          },
          {
            label: "Last change",
            value: `${formatDateTime(rule.updated_at)}${
              rule.updated_by || rule.created_by ? ` by ${rule.updated_by || rule.created_by}` : ""
            }`,
          },
        ]
      : []),
    ...(item?.last_seen ? [{ label: "Last seen", value: formatDateTime(item.last_seen) }] : []),
  ];

  return (
    <EnterpriseModal
      open
      title={row.name}
      description={entryTypeLine(row)}
      onClose={onClose}
      closeDisabled={saving}
      className="!w-[min(48rem,calc(100vw-2rem))]"
      actions={
        canWrite ? (
          <>
            {rule && (
              <>
                <EnterpriseButton tone="danger" onClick={() => onArchive(rule)} disabled={saving}>
                  Archive
                </EnterpriseButton>
                <EnterpriseButton
                  onClick={() => onToggle(rule, !rule.enabled)}
                  disabled={saving}
                >
                  {rule.enabled ? "Disable" : "Enable"}
                </EnterpriseButton>
                <EnterpriseButton onClick={() => onValidate(rule)} disabled={saving}>
                  Validate
                </EnterpriseButton>
              </>
            )}
            <EnterpriseButton tone="primary" onClick={() => onEdit(row)} disabled={saving}>
              {rule ? "Edit" : "Manage"}
            </EnterpriseButton>
          </>
        ) : undefined
      }
    >
      <div className="space-y-4 py-1">
        <FactGrid facts={facts} />

        {rule && (
          <DialogSection title="Last validation">
            {validation ? (
              <ValidationSummary
                valid={validation.valid}
                severity={validation.severity}
                errors={validation.messages}
                warnings={validation.warnings}
              />
            ) : (
              <p className="text-sm text-slate-500">This entry has not been validated yet.</p>
            )}
          </DialogSection>
        )}

        {advisory}

        <TechnicalDetails title="Technical data">
          <JsonBlock
            value={{
              ...(item
                ? { id: item.id, type: item.type, name: item.name, target: item.target, metadata: item.metadata ?? {} }
                : {}),
              ...(rule
                ? { managed_entry: { id: rule.id, type: rule.type, metadata: rule.metadata ?? {} } }
                : {}),
            }}
          />
        </TechnicalDetails>

        {error && <EnterpriseErrorState title="The request failed" message={error} />}
        {notice && <Notice tone={notice.tone}>{notice.text}</Notice>}
      </div>
    </EnterpriseModal>
  );
}
