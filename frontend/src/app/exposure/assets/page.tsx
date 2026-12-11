"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { RefreshCw, ScanSearch } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseBadge,
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFilterBar,
  EnterpriseIconButton,
  EnterprisePageHeader,
  EnterprisePagination,
  EnterpriseQuickFilters,
  EnterpriseSearchInput,
  EnterpriseSection,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { formatDateTime, relativeTime } from "@/lib/format";
import { SOC_TABLE_CLASSES, SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import AssetDialog from "../AssetDialog";
import { errorMessage, getJson } from "../api";
import { AssetSourceBadges, RiskLabel, useExposureUser } from "../components";
import { formatCount } from "../format";
import type { ExposureAsset, PagedResponse } from "../types";

/** The API returns at most 1000 assets per call: enough for a SOC's own networks. */
const FETCH_LIMIT = 1000;
const PAGE_SIZE = 50;
const SEARCH_DELAY_MS = 300;

const VIEWS = [
  { id: "all", label: "All", alert: false, match: () => true },
  { id: "findings", label: "With findings", alert: false, match: (asset: ExposureAsset) => asset.open_findings > 0 },
  { id: "kev", label: "Known exploited", alert: true, match: (asset: ExposureAsset) => asset.kev_findings > 0 },
  { id: "unscanned", label: "Not scanned", alert: false, match: (asset: ExposureAsset) => !asset.last_scanned_at },
] as const;

type ViewId = (typeof VIEWS)[number]["id"];

export default function ExposureAssetsPage() {
  const { canOperate, isAdmin } = useExposureUser();
  const [data, setData] = useState<PagedResponse<ExposureAsset> | null>(null);
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [view, setView] = useState<ViewId>("all");
  const [page, setPage] = useState(1);
  const [assetId, setAssetId] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const requestRef = useRef(0);

  const load = useCallback(async () => {
    // Only the latest request may update the list: an older answer can arrive last.
    const request = ++requestRef.current;

    try {
      setRefreshing(true);
      setError(null);
      const params = new URLSearchParams({ limit: String(FETCH_LIMIT) });
      if (query) params.set("q", query);
      const result = await getJson<PagedResponse<ExposureAsset>>(`/exposure/assets?${params.toString()}`);
      if (request === requestRef.current) setData(result);
    } catch (err) {
      if (request === requestRef.current) setError(errorMessage(err));
    } finally {
      if (request === requestRef.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, [query]);

  // Links such as /exposure/assets?focus=12 open the asset; ?q= starts a search.
  useEffect(() => {
    const timer = window.setTimeout(() => {
      const params = new URLSearchParams(window.location.search);
      const focus = Number(params.get("focus"));
      const q = params.get("q")?.trim();
      if (Number.isInteger(focus) && focus > 0) setAssetId(focus);
      if (q) {
        setSearch(q);
        setQuery(q);
      }
    }, 0);

    return () => window.clearTimeout(timer);
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void load();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [load]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQuery(search.trim());
      setPage(1);
    }, SEARCH_DELAY_MS);

    return () => window.clearTimeout(timer);
  }, [search]);

  const assets = useMemo(() => data?.items ?? [], [data?.items]);
  const counts = useMemo(
    () =>
      Object.fromEntries(VIEWS.map((item) => [item.id, assets.filter(item.match).length])) as Record<
        ViewId,
        number
      >,
    [assets]
  );
  const visible = useMemo(() => {
    const match = VIEWS.find((item) => item.id === view)?.match ?? (() => true);
    return assets.filter(match);
  }, [assets, view]);
  const totalPages = Math.max(Math.ceil(visible.length / PAGE_SIZE), 1);
  const currentPage = Math.min(page, totalPages);
  const pageItems = visible.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);
  const filtered = Boolean(query) || view !== "all";
  const truncated = (data?.total ?? 0) > assets.length;

  function resetFilters() {
    setSearch("");
    setQuery("");
    setView("all");
    setPage(1);
  }

  function closeDialog() {
    setAssetId(null);
    // Drop ?focus= so a reload does not open the dialog again.
    if (window.location.search.includes("focus=")) {
      window.history.replaceState(window.history.state, "", window.location.pathname);
    }
  }

  return (
    <AppShell width="wide">
      <EnterprisePageHeader
        title="Assets"
        description="Every device seen on the network, riskiest first. Open one for its services, findings and notes."
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh assets"
            onClick={() => void load()}
            disabled={refreshing}
          />
        }
      />

      <div className="space-y-4">
        <EnterpriseQuickFilters
          label="Asset views"
          items={VIEWS.map((item) => ({
            id: item.id,
            label: item.label,
            alert: item.alert,
            count: data ? counts[item.id] : null,
          }))}
          value={view}
          onChange={(id) => {
            setView(id);
            setPage(1);
          }}
        />

        <EnterpriseFilterBar label="Filter assets">
          <EnterpriseSearchInput
            label="Search assets"
            hideLabel
            value={search}
            onChange={setSearch}
            onClear={() => setSearch("")}
            placeholder="Search by IP, hostname, label, vendor or OS"
            containerClassName="min-w-[14rem] max-w-xl flex-1"
          />
          {filtered && (
            <EnterpriseButton onClick={resetFilters} tone="ghost">
              Reset
            </EnterpriseButton>
          )}
        </EnterpriseFilterBar>

        {error && (
          <EnterpriseErrorState
            title="The asset list could not be updated"
            message={`${error}${data ? ". The last loaded data remains visible." : ""}`}
            onRetry={load}
          />
        )}

        <EnterpriseSection className="overflow-hidden !p-0">
          {loading ? (
            <EnterpriseSkeleton label="Loading assets" rows={8} className="p-5" />
          ) : pageItems.length === 0 ? (
            filtered ? (
              <EnterpriseEmptyState
                title="No assets match these filters"
                action={
                  <EnterpriseButton onClick={resetFilters} size="xs">
                    Reset filters
                  </EnterpriseButton>
                }
                className="py-14"
              />
            ) : (
              <EnterpriseEmptyState
                icon={<ScanSearch className="h-5 w-5" />}
                title="No assets yet"
                description="The inventory fills when a network scan runs or when the Wazuh agents are imported."
                action={
                  <EnterpriseButton href="/exposure/scans" size="xs" tone="primary">
                    Go to scans
                  </EnterpriseButton>
                }
                className="py-14"
              />
            )
          ) : (
            <>
              <div className="relative overflow-x-auto">
                <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[1040px]")}>
                  <colgroup>
                    <col className="w-[8rem]" />
                    <col />
                    <col className="w-[12rem]" />
                    <col className="w-[11rem]" />
                    <col className="w-[9.5rem]" />
                    <col className="w-[6.5rem]" />
                    <col className="w-[4.5rem]" />
                    <col className="w-[9rem]" />
                  </colgroup>
                  <thead className={SOC_TABLE_CLASSES.head}>
                    <tr>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>Risk</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Asset</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Device</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>OS</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Sources</th>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "text-right")}>Open findings</th>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "text-right")}>KEV</th>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>Last seen</th>
                    </tr>
                  </thead>
                  <tbody className={SOC_TABLE_CLASSES.body}>
                    {pageItems.map((asset) => (
                      <AssetRow key={asset.id} asset={asset} onOpen={() => setAssetId(asset.id)} />
                    ))}
                  </tbody>
                </table>
              </div>
              <EnterprisePagination
                page={currentPage}
                totalPages={totalPages}
                total={visible.length}
                noun="asset"
                onChange={setPage}
                disabled={refreshing}
              />
            </>
          )}
        </EnterpriseSection>

        {truncated && (
          <p className="text-xs text-slate-500">
            Only the {formatCount(assets.length)} riskiest of {formatCount(data?.total)} assets are listed. Search to
            narrow the list.
          </p>
        )}
      </div>

      {assetId !== null && (
        <AssetDialog
          key={assetId}
          assetId={assetId}
          canOperate={canOperate}
          isAdmin={isAdmin}
          onClose={closeDialog}
          onSaved={() => void load()}
        />
      )}
    </AppShell>
  );
}

function AssetRow({ asset, onOpen }: { asset: ExposureAsset; onOpen: () => void }) {
  const device = asset.vendor ?? (asset.hostname && asset.hostname !== asset.name ? asset.hostname : null);
  const deviceDetail = asset.vendor && asset.hostname && asset.hostname !== asset.name ? asset.hostname : asset.mac;

  return (
    <tr className={cx(SOC_TABLE_CLASSES.row, "relative")}>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5")}>
        {asset.open_findings > 0 ? (
          <RiskLabel band={asset.risk_band} score={asset.risk_score} />
        ) : (
          <span className="text-sm text-slate-500">None</span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <button type="button" onClick={onOpen} className={cx(SOC_TABLE_CLASSES.rowLink, "break-words text-left")}>
          {asset.name}
        </button>
        <span className={cx(SOC_TABLE_CLASSES.secondary, "flex flex-wrap items-center gap-x-2")}>
          <span className="font-mono">{asset.ip}</span>
          {asset.excluded && (
            <EnterpriseBadge tone="muted" size="compact" title="Excluded from port and service scans">
              Excluded
            </EnterpriseBadge>
          )}
        </span>
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
        {device ?? <span className="text-slate-500">-</span>}
        {deviceDetail && (
          <span className={cx(SOC_TABLE_CLASSES.secondary, "break-all font-mono")}>{deviceDetail}</span>
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
        {asset.os_name ?? <span className="text-slate-500">-</span>}
        {asset.os_name && asset.os_accuracy ? (
          <span className={SOC_TABLE_CLASSES.secondary}>{asset.os_accuracy}% match</span>
        ) : null}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <AssetSourceBadges sources={asset.sources} />
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "text-right tabular-nums")}>
        {asset.open_findings > 0 ? formatCount(asset.open_findings) : <span className="text-slate-500">0</span>}
      </td>
      <td
        className={cx(
          SOC_TABLE_CLASSES.cell,
          "text-right tabular-nums",
          asset.kev_findings > 0 ? cx("font-semibold", SOC_TONE_CLASSES.critical.text) : "text-slate-500"
        )}
      >
        {formatCount(asset.kev_findings)}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pr-5")}>
        {relativeTime(asset.last_seen) || "-"}
        <span className={SOC_TABLE_CLASSES.secondary}>{formatDateTime(asset.last_seen)}</span>
      </td>
    </tr>
  );
}
