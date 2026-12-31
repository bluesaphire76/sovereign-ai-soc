"use client";

import { useState } from "react";
import { ENTERPRISE_FIELD_CLASS, EnterpriseFactList, EnterpriseField } from "@/components/enterprise";
import { sendJson } from "@/lib/api";
import { minutesLabel, type SoarAction } from "@/lib/soar";
import { DryRunResult } from "./ActionItem";
import FormDialog from "./FormDialog";

export type ActionDecision = { kind: "approve" | "reject" | "remove"; action: SoarAction };

const WORDS = {
  approve: { title: "Approve and start this action?", submit: "Approve and start" },
  reject: { title: "Reject this request?", submit: "Reject" },
  remove: { title: "End this action now?", submit: "End now" },
};

/** The decision of an administrator on an action. It changes the network, so an approval asks for the password. */
export default function ActionDecisionDialog({
  decision,
  onClose,
  onDecided,
}: {
  decision: ActionDecision;
  onClose: () => void;
  onDecided: () => void;
}) {
  const { kind, action } = decision;
  const [password, setPassword] = useState("");
  const [text, setText] = useState("");

  async function save() {
    const body = {
      approve: { password, note: text.trim() || null },
      reject: { reason: text.trim() },
      remove: undefined,
    }[kind];
    await sendJson(`/soar/actions/${action.id}/${kind}`, "POST", body);
    onDecided();
  }

  return (
    <FormDialog
      title={WORDS[kind].title}
      submitLabel={WORDS[kind].submit}
      tone={kind === "reject" ? "danger" : "primary"}
      disabled={(kind === "approve" && !password) || (kind === "reject" && !text.trim())}
      errorTitle="Your decision was not saved"
      onSubmit={save}
      onClose={onClose}
    >
      <EnterpriseFactList
        facts={[
          { label: "Action", value: action.title },
          { label: "Address", value: action.target, mono: true },
          { label: "Device", value: action.device_name },
          { label: "Duration", value: minutesLabel(action.minutes) },
          { label: "Reason", value: action.reason },
          ...(kind === "approve" && action.ends ? [{ label: "How it ends", value: action.ends }] : []),
        ]}
      />
      {kind === "approve" && (
        <>
          <DryRunResult action={action} />
          <EnterpriseField label="Your password" hint="The network changes as soon as you approve.">
            <input
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              className={ENTERPRISE_FIELD_CLASS}
            />
          </EnterpriseField>
        </>
      )}
      {kind !== "remove" && (
        <EnterpriseField
          label={kind === "reject" ? "Reason" : "Note"}
          hint={kind === "reject" ? "Required. The analyst reads it in the history." : "Optional. It is saved with your decision."}
        >
          <textarea
            rows={2}
            maxLength={1000}
            value={text}
            onChange={(event) => setText(event.target.value)}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>
      )}
    </FormDialog>
  );
}
