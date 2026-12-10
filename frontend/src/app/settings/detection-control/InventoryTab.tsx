"use client";

import { useState } from "react";
import { Plus } from "lucide-react";
import {
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseFilterBar,
  EnterpriseQuickFilters,
  EnterpriseSearchInput,
  EnterpriseSelect,
  EnterpriseTextButton,
  type EnterpriseQuickFilter,
} from "@/components/enterprise";
import { relativeTime } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TABLE_CLASSES, cx } from "@/lib/semantic-styles";
import {
  DEFAULT_ENTRY_FILTERS,
  entryStatusTone,
  entryTypeLine,
  filterEntryRows,
  matcherKindLabel,
  type EntryFilters,
  type EntryOriginFilter,
  type EntryRow,
  type EntryStatusFilter,
  type InventoryCategory,
} from "./entries";
import { StatusText, plainLabel } from "./shared";

const CATEGORIES: Array<{ id: InventoryCategory; label: string }> = [
  { id: "rules", label: "Rules" },
  { id: "exceptions", label: "Exceptions" },
  { id: "sources", label: "Sources" },
  { id: "policies", label: "Policies" },
  { id: "services", label: "Services" },
];

const ROW_LIMIT = 15;

export default function InventoryTab({
  rows,
  filters,
  canWrite,
  saving,
  onFiltersChange,
  onOpen,
  onEdit,
  onCreate,
}: {
  rows: EntryRow[];
  filters: EntryFilters;
  canWrite: boolean;
  saving: boolean;
  onFiltersChange: (filters: EntryFilters) => void;
  onOpen: (row: EntryRow) => void;
  onEdit: (row: EntryRow) => void;
  onCreate: () => void;
}) {
  const [showAll, setShowAll] = useState(false);
  const filteredRows = filterEntryRows(rows, filters);
  const visibleRows = showAll ? filteredRows : filteredRows.slice(0, ROW_LIMIT);
  const views: Array<EnterpriseQuickFilter<InventoryCategory | "all">> = [
    { id: "all", label: "All", count: rows.length },
    ...CATEGORIES.map((category) => ({
      ...category,
      count: rows.filter((row) => row.category === category.id).length,
    })),
  ];
  const statusCount = (status: Exclude<EntryStatusFilter, "all">) =>
    rows.filter((row) => row[status]).length;

  return (
    <div className="space-y-4">
      <EnterpriseQuickFilters
        label="Type of entry"
        items={views}
        value={filters.category}
        onChange={(category) => onFiltersChange({ ...filters, category })}
      />

      <EnterpriseFilterBar label="Filter the inventory">
        <EnterpriseSearchInput
          label="Search the inventory"
          hideLabel
          value={filters.search}
          onChange={(search) => onFiltersChange({ ...filters, search })}
          onClear={() => onFiltersChange({ ...filters, search: "" })}
          placeholder="Search name, rule ID, target, owner..."
          containerClassName="min-w-[16rem] flex-1"
        />
        <EnterpriseSelect
          variant="inline"
          label="Status"
          value={filters.status}
          onChange={(status) =>
            onFiltersChange({ ...filters, status: status as EntryStatusFilter })
          }
          options={[
            { value: "all", label: "Any" },
            { value: "active", label: `Active (${statusCount("active")})` },
            { value: "disabled", label: `Disabled or read-only (${statusCount("disabled")})` },
            { value: "failed", label: `Failed validation (${statusCount("failed")})` },
          ]}
        />
        <EnterpriseSelect
          variant="inline"
          label="Origin"
          value={filters.origin}
          onChange={(origin) =>
            onFiltersChange({ ...filters, origin: origin as EntryOriginFilter })
          }
          options={[
            { value: "all", label: "Any" },
            { value: "managed", label: "Managed here" },
            { value: "discovered", label: "Discovered" },
          ]}
        />
        {canWrite && (
          <EnterpriseButton
            tone="primary"
            onClick={onCreate}
            disabled={saving}
            icon={<Plus aria-hidden="true" className="h-4 w-4" />}
          >
            New entry
          </EnterpriseButton>
        )}
      </EnterpriseFilterBar>

      {filteredRows.length === 0 ? (
        <div className={SOC_CONTROL_CLASSES.section}>
          <EnterpriseEmptyState
            title={rows.length === 0 ? "The inventory is empty" : "No entries match these filters"}
            description={
              rows.length === 0
                ? "Rules, sources and policies appear here when they are found in the repository or created as entries."
                : undefined
            }
            action={
              rows.length > 0 ? (
                <EnterpriseButton size="xs" onClick={() => onFiltersChange(DEFAULT_ENTRY_FILTERS)}>
                  Clear filters
                </EnterpriseButton>
              ) : undefined
            }
          />
        </div>
      ) : (
        <div className={cx(SOC_CONTROL_CLASSES.section, "overflow-hidden")}>
          <div className="relative overflow-x-auto">
            <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[880px]")}>
              <colgroup>
                <col className="w-[39%]" />
                <col className="w-[25%]" />
                <col className="w-[13%]" />
                <col className="w-[13%]" />
                <col className="w-[10%]" />
              </colgroup>
              <thead className={SOC_TABLE_CLASSES.head}>
                <tr>
                  <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Name</th>
                  <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Applies to</th>
                  <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Status</th>
                  <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Origin</th>
                  <th scope="col" className={SOC_TABLE_CLASSES.headCell}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className={SOC_TABLE_CLASSES.body}>
                {visibleRows.map((row) => (
                  <EntryTableRow
                    key={row.key}
                    row={row}
                    canWrite={canWrite}
                    saving={saving}
                    onOpen={onOpen}
                    onEdit={onEdit}
                  />
                ))}
              </tbody>
            </table>
          </div>
          {filteredRows.length > ROW_LIMIT && (
            <div className="border-t border-slate-800 px-3 py-2.5">
              <EnterpriseTextButton onClick={() => setShowAll((value) => !value)}>
                {showAll ? `Show the first ${ROW_LIMIT}` : `Show all ${filteredRows.length}`}
              </EnterpriseTextButton>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function EntryTableRow({
  row,
  canWrite,
  saving,
  onOpen,
  onEdit,
}: {
  row: EntryRow;
  canWrite: boolean;
  saving: boolean;
  onOpen: (row: EntryRow) => void;
  onEdit: (row: EntryRow) => void;
}) {
  const { item, rule } = row;
  const target = rule ? rule.matcher_value : item?.target || "-";
  const hasWarnings = rule?.last_validation_status?.toUpperCase() === "WARNING";
  // Nearly every discovered item is global: only another scope is worth a line.
  const showScope = Boolean(rule) || row.scope.toLowerCase() !== "global";

  return (
    <tr className={SOC_TABLE_CLASSES.row}>
      <td className={SOC_TABLE_CLASSES.cell}>
        <button
          type="button"
          onClick={() => onOpen(row)}
          className={cx(
            "line-clamp-2 max-w-full break-words rounded-sm text-left font-medium text-slate-100 hover:text-cyan-300",
            SOC_CONTROL_CLASSES.focus
          )}
        >
          {row.name}
        </button>
        <span className={SOC_TABLE_CLASSES.secondary}>{entryTypeLine(row)}</span>
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <span className={cx("block truncate", rule && "font-mono text-[13px]")} title={target}>
          {target}
        </span>
        {showScope && (
          <span className={cx(SOC_TABLE_CLASSES.secondary, "truncate")} title={row.scope}>
            {rule ? `${matcherKindLabel(rule.matcher_kind)} · ` : ""}Scope: {row.scope || "-"}
          </span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <StatusText tone={entryStatusTone(row)}>{plainLabel(row.status)}</StatusText>
        {row.failed && row.status !== "FAILED_VALIDATION" && rule && (
          <span className={cx(SOC_TABLE_CLASSES.secondary, "pl-4")}>Validation failed</span>
        )}
        {hasWarnings && (
          <span className={cx(SOC_TABLE_CLASSES.secondary, "pl-4")}>Has warnings</span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {rule ? (
          <>
            Managed here
            <span className={cx(SOC_TABLE_CLASSES.secondary, "truncate")}>
              {[rule.owner, relativeTime(rule.updated_at)].filter(Boolean).join(" · ")}
            </span>
          </>
        ) : (
          <span className="text-slate-400">Discovered</span>
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "text-right")}>
        {canWrite ? (
          <EnterpriseButton
            size="xs"
            onClick={() => onEdit(row)}
            disabled={saving}
            ariaLabel={`${rule ? "Edit" : "Manage"} ${row.name}`}
            title={rule ? undefined : "Create an entry that manages this item"}
          >
            {rule ? "Edit" : "Manage"}
          </EnterpriseButton>
        ) : (
          <EnterpriseButton size="xs" onClick={() => onOpen(row)} ariaLabel={`Details of ${row.name}`}>
            Details
          </EnterpriseButton>
        )}
      </td>
    </tr>
  );
}
