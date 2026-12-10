"use client";

import { ChevronDown, Loader2, Sparkles } from "lucide-react";
import {
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { humanizeLabel } from "@/lib/format";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

export type AiGenerationStatus =
  | "idle"
  | "queued"
  | "running"
  | "completed"
  | "failed";

export type PlaybookRecommendationItem = {
  card_type?: string | null;
  title?: string | null;
  category?: string | null;
  relevance_score?: number | null;
  why_suggested?: string[];
  recommended_checks?: string[];
  gui_targets?: string[];
  operational_use?: string | null;
  source_type: string;
  source: string;
  score: number | null;
  excerpt: string;
  chunk_index?: number | null;
  content_hash?: string | null;
};

export type RecommendedPlaybooksResponse = {
  target_type: "incident" | "case" | string;
  target_id: number;
  enabled: boolean;
  status: string;
  source_type: string;
  recommendations: PlaybookRecommendationItem[];
  result_count: number;
  decision_boundary: string;
  message: string;
  error_type?: string | null;
};

function formatScore(value: number | null | undefined) {
  if (value === null || value === undefined) return "-";
  return Number(value).toFixed(3);
}

function sourceLabel(value: string | null | undefined) {
  if (!value) return "Knowledge base";
  const parts = value.split(/[\\/]/).filter(Boolean);
  return parts.slice(-2).join("/") || value;
}

function cleanList(items: string[] | undefined) {
  return (items ?? []).map((item) => item.trim()).filter(Boolean);
}

export default function RecommendedPlaybooksPanel({
  response,
  loading,
  error,
  generationStatus,
  onGenerate,
}: {
  response: RecommendedPlaybooksResponse | null;
  loading: boolean;
  error: string | null;
  generationStatus: AiGenerationStatus;
  onGenerate: () => void;
}) {
  const recommendations = response?.recommendations ?? [];
  const generationActive =
    generationStatus === "queued" || generationStatus === "running";
  const unavailable = response !== null && response.status.toUpperCase() !== "OK";

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-2xl text-sm leading-6 text-slate-400">
          {unavailable
            ? response.message
            : "Procedures from the knowledge base that match this context. Check them against the evidence before acting."}
        </p>
        <div className="flex items-center gap-3">
          {generationStatus !== "idle" ? (
            <span
              role="status"
              className={cx(
                "text-xs",
                generationStatus === "failed" ? "text-orange-300" : "text-slate-400"
              )}
            >
              {generationStatus.charAt(0).toUpperCase() + generationStatus.slice(1)}
            </span>
          ) : null}
          <EnterpriseButton
            onClick={onGenerate}
            disabled={loading || generationActive}
            size="xs"
            icon={
              generationActive ? (
                <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Sparkles aria-hidden="true" className="h-3.5 w-3.5" />
              )
            }
          >
            Generate playbook suggestions
          </EnterpriseButton>
        </div>
      </div>

      {error && <EnterpriseErrorState title="Playbooks could not be loaded" message={error} />}

      {loading && !response ? <EnterpriseSkeleton label="Loading playbooks" rows={3} /> : null}

      {!loading && response && !unavailable && recommendations.length === 0 ? (
        <EnterpriseEmptyState title="No playbook matches this context" />
      ) : null}

      {recommendations.length > 0 ? (
        <ul className="divide-y divide-slate-800 rounded-lg border border-slate-800">
          {recommendations.slice(0, 4).map((item, index) => (
            <li key={`${item.source}-${item.chunk_index ?? index}-${index}`}>
              <PlaybookItem item={item} open={index === 0} />
            </li>
          ))}
        </ul>
      ) : null}

      {response?.decision_boundary ? (
        <p className="text-xs leading-5 text-slate-500">{response.decision_boundary}</p>
      ) : null}
    </div>
  );
}

function PlaybookItem({ item, open }: { item: PlaybookRecommendationItem; open: boolean }) {
  const checks = cleanList(item.recommended_checks).slice(0, 4);
  const reasons = cleanList(item.why_suggested).slice(0, 2);
  const targets = cleanList(item.gui_targets).slice(0, 5);

  return (
    <details open={open} className="group">
      <summary
        className={cx(
          "flex cursor-pointer list-none items-start justify-between gap-3 px-4 py-3 hover:bg-slate-800/40 [&::-webkit-details-marker]:hidden",
          SOC_CONTROL_CLASSES.focus
        )}
      >
        <span className="min-w-0">
          <span className="block text-sm font-medium text-slate-100">
            {item.title || sourceLabel(item.source)}
          </span>
          <span className="mt-0.5 block text-xs leading-5 text-slate-500">
            {item.operational_use || humanizeLabel(item.category, "General")}
          </span>
        </span>
        <ChevronDown
          aria-hidden="true"
          className="mt-1 h-4 w-4 shrink-0 text-slate-500 transition-transform group-open:rotate-180"
        />
      </summary>

      <div className="space-y-4 border-t border-slate-800 px-4 py-4 text-sm leading-6">
        {checks.length > 0 && (
          <div>
            <h3 className="font-medium text-slate-300">What to check</h3>
            <ol className="mt-1 list-decimal space-y-1 pl-5 text-slate-200 marker:text-slate-500">
              {checks.map((check) => (
                <li key={check}>{check}</li>
              ))}
            </ol>
          </div>
        )}

        {targets.length > 0 && (
          <p className="text-slate-400">
            <span className="text-slate-500">Where: </span>
            {targets.join(" · ")}
          </p>
        )}

        {reasons.length > 0 && (
          <p className="text-slate-400">
            <span className="text-slate-500">Why this one: </span>
            {reasons.join(" ")}
          </p>
        )}

        <details>
          <summary
            className={cx(
              "w-fit cursor-pointer rounded-sm text-xs text-slate-500 hover:text-slate-300",
              SOC_CONTROL_CLASSES.focus
            )}
          >
            Source: {sourceLabel(item.source)}
          </summary>
          <p className="mt-2 text-xs leading-5 text-slate-400">{item.excerpt || "No excerpt available."}</p>
          <p className="mt-1 text-xs text-slate-500">
            {[
              humanizeLabel(item.category, "General"),
              `similarity ${formatScore(item.score)}`,
              item.relevance_score == null ? null : `relevance ${item.relevance_score}`,
              item.chunk_index == null ? null : `part ${item.chunk_index}`,
            ]
              .filter(Boolean)
              .join(" · ")}
          </p>
        </details>
      </div>
    </details>
  );
}
