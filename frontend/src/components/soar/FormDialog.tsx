"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import { EnterpriseButton, EnterpriseErrorState, EnterpriseModal } from "@/components/enterprise";
import { errorMessage } from "@/lib/api";

/** A dialog that sends one form: it closes when the SOC accepts it and shows the answer when it does not. */
export default function FormDialog({
  title,
  description,
  children,
  submitLabel,
  busyLabel = "Saving...",
  tone = "primary",
  disabled = false,
  errorTitle,
  onSubmit,
  onClose,
}: {
  title: string;
  description?: string;
  children?: ReactNode;
  /** Null when there is nothing to send. */
  submitLabel: string | null;
  busyLabel?: string;
  tone?: "primary" | "danger";
  disabled?: boolean;
  errorTitle: string;
  onSubmit: () => Promise<unknown>;
  onClose: () => void;
}) {
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving || disabled || !submitLabel) return;

    try {
      setSaving(true);
      setError(null);
      await onSubmit();
      onClose();
    } catch (err) {
      setError(errorMessage(err));
      setSaving(false);
    }
  }

  return (
    <EnterpriseModal
      open
      title={title}
      description={description}
      onClose={onClose}
      closeDisabled={saving}
      className="!w-[min(38rem,calc(100vw-2rem))]"
    >
      <form onSubmit={(event) => void submit(event)} className="space-y-4">
        <fieldset disabled={saving} className="min-w-0 space-y-4">
          {children}
        </fieldset>
        {error && <EnterpriseErrorState title={errorTitle} message={error} />}
        <div className="flex flex-wrap justify-end gap-2 border-t border-slate-800 pt-4">
          <EnterpriseButton onClick={onClose} disabled={saving}>
            {submitLabel ? "Cancel" : "Close"}
          </EnterpriseButton>
          {submitLabel && (
            <EnterpriseButton type="submit" tone={tone} disabled={saving || disabled}>
              {saving ? busyLabel : submitLabel}
            </EnterpriseButton>
          )}
        </div>
      </form>
    </EnterpriseModal>
  );
}
