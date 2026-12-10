"use client";

import { SOC_CONTROL_CLASSES, SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import { groupFeatures, policyReach, type FeaturePolicy } from "./policy-model";

type PolicyListProps = {
  features: FeaturePolicy[];
  selectedKey: string | null;
  unsavedKeys: string[];
  onSelect: (featureKey: string) => void;
};

/** AI features with the place their data may go to, by area of the SOC. */
export default function PolicyList({ features, selectedKey, unsavedKeys, onSelect }: PolicyListProps) {
  return (
    <nav
      aria-label="AI features"
      className={cx(
        SOC_CONTROL_CLASSES.section,
        "max-h-96 space-y-4 self-start overflow-y-auto p-3 lg:max-h-none"
      )}
    >
      {groupFeatures(features).map((group) => (
        <div key={group.label}>
          <h2 className="px-3 pb-1 text-xs font-medium text-slate-500">{group.label}</h2>
          <ul className="space-y-0.5">
            {group.items.map((policy) => {
              const selected = policy.feature_key === selectedKey;
              const reach = policyReach(policy);

              return (
                <li key={policy.feature_key}>
                  <button
                    type="button"
                    aria-current={selected ? "true" : undefined}
                    onClick={() => onSelect(policy.feature_key)}
                    className={cx(
                      "block w-full rounded-lg px-3 py-2 text-left transition",
                      SOC_CONTROL_CLASSES.focus,
                      selected ? "bg-slate-800" : "hover:bg-slate-800/50"
                    )}
                  >
                    <span className="flex items-baseline justify-between gap-2">
                      <span className="min-w-0 break-words text-sm font-medium text-slate-100">
                        {policy.display_name}
                      </span>
                      {unsavedKeys.includes(policy.feature_key) && (
                        <span className="shrink-0 text-xs font-medium text-amber-300">Unsaved</span>
                      )}
                    </span>
                    <span className="mt-0.5 flex items-center gap-2 text-xs leading-5 text-slate-400">
                      <span
                        aria-hidden="true"
                        className={cx("h-2 w-2 shrink-0 rounded-full", SOC_TONE_CLASSES[reach.tone].dot)}
                      />
                      {reach.short}
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}
