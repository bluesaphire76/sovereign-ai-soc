"use client";

import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { EnterpriseButton, EnterpriseModal } from "@/components/enterprise";

type FormDialogProps = {
  title: string;
  description?: string;
  dirty: boolean;
  saving: boolean;
  saveLabel: string;
  saveDisabled: boolean;
  error: string | null;
  onSave: () => void;
  onClose: () => void;
  children: ReactNode;
};

/**
 * An edit dialog that asks before it drops typed changes when it is closed
 * with Escape, the close button or a click outside it.
 */
export default function FormDialog({
  title,
  description,
  dirty,
  saving,
  saveLabel,
  saveDisabled,
  error,
  onSave,
  onClose,
  children,
}: FormDialogProps) {
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const fieldsRef = useRef<HTMLDivElement>(null);

  // The dialog opens with the focus on its close button: move it to the first field.
  useEffect(() => {
    fieldsRef.current?.querySelector<HTMLElement>("input, select, textarea")?.focus();
  }, []);

  // Browsers close a dialog on a second Escape even if the first one was refused.
  // While this component is mounted the dialog must stay open, with its edits.
  // A layout effect removes the listener before the close event of an unmount.
  useLayoutEffect(() => {
    const dialog = fieldsRef.current?.closest("dialog");
    if (!dialog) return;

    const reopen = () => {
      if (!dialog.open) dialog.showModal();
    };
    dialog.addEventListener("close", reopen);
    return () => dialog.removeEventListener("close", reopen);
  }, []);

  return (
    <EnterpriseModal
      open
      title={title}
      description={description}
      onClose={() => (dirty ? setConfirmDiscard(true) : onClose())}
      closeDisabled={saving}
      className="w-[min(42rem,calc(100vw-2rem))]"
      actions={
        confirmDiscard ? (
          <>
            <p role="alert" className="mr-auto self-center text-sm text-slate-200">
              Discard your changes?
            </p>
            <EnterpriseButton autoFocus onClick={() => setConfirmDiscard(false)}>
              Keep editing
            </EnterpriseButton>
            <EnterpriseButton tone="danger" onClick={onClose}>
              Discard
            </EnterpriseButton>
          </>
        ) : (
          <>
            <EnterpriseButton disabled={saving} onClick={onClose}>
              Cancel
            </EnterpriseButton>
            <EnterpriseButton tone="primary" disabled={saving || saveDisabled} onClick={onSave}>
              {saving ? "Saving..." : saveLabel}
            </EnterpriseButton>
          </>
        )
      }
    >
      <div ref={fieldsRef} className="space-y-4">
        {children}
        {error && (
          <p role="alert" className="whitespace-pre-wrap break-words text-sm text-red-300">
            {error}
          </p>
        )}
      </div>
    </EnterpriseModal>
  );
}
