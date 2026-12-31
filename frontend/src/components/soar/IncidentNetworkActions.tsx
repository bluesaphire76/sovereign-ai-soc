"use client";

import { useCallback, useState } from "react";
import {
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseSection,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { errorMessage, getJson } from "@/lib/api";
import { SOAR_ACTIVITY_CHANGED, isMoving, type SoarAction } from "@/lib/soar";
import ActionItem from "./ActionItem";
import RequestActionDialog from "./RequestActionDialog";
import { usePolling } from "./usePolling";

/** Ask for an action on the network for one incident and follow it. The decisions stay in SOAR activity. */
export default function IncidentNetworkActions({ incidentId }: { incidentId: number }) {
  const [actions, setActions] = useState<SoarAction[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);

  const load = useCallback(async () => {
    try {
      const data = await getJson<{ items: SoarAction[] }>(`/soar/actions?incident_id=${incidentId}`);
      setActions(data.items);
      setError(null);
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [incidentId]);
  usePolling(load, actions?.some(isMoving) ?? false);

  return (
    <EnterpriseSection
      title="Network actions"
      description="Block an address or isolate a host for a limited time. An administrator approves each request in SOAR activity."
      actions={
        <>
          <EnterpriseButton href="/soar" size="xs">
            Open SOAR activity
          </EnterpriseButton>
          <EnterpriseButton tone="primary" size="xs" onClick={() => setAsking(true)}>
            Request an action
          </EnterpriseButton>
        </>
      }
    >
      {error && <EnterpriseErrorState title="Network actions could not be loaded" message={error} onRetry={load} />}
      {actions === null ? (
        !error && <EnterpriseSkeleton label="Loading network actions" rows={2} />
      ) : actions.length === 0 ? (
        <EnterpriseEmptyState title="No network action for this incident" />
      ) : (
        <ul className="divide-y divide-slate-800">
          {actions.map((action) => (
            <ActionItem key={action.id} action={action} showIncident={false} />
          ))}
        </ul>
      )}
      {asking && (
        <RequestActionDialog
          incidentId={incidentId}
          onClose={() => setAsking(false)}
          onRequested={() => {
            window.dispatchEvent(new Event(SOAR_ACTIVITY_CHANGED));
            void load();
          }}
        />
      )}
    </EnterpriseSection>
  );
}
