import { useEffect, useRef, useState } from "react";
import { errorMessage } from "../lib/errors";
import { Button } from "./Button";

interface Props {
  title: string;
  message: string;
  confirmLabel: string;
  /** Runs when confirmed. The dialog closes on success and shows the error otherwise. */
  onConfirm: () => Promise<void>;
  onClose: () => void;
}

/** A modal confirmation for destructive actions. Render it only while it is open. */
export function ConfirmDialog({ title, message, confirmLabel, onConfirm, onClose }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const element = dialog.current;
    element?.showModal();
    // Cancel is focused first, so that a stray Enter doesn't delete anything.
    cancel.current?.focus();
    return () => element?.close();
  }, []);

  const confirm = async () => {
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
      onClose();
    } catch (e) {
      setError(errorMessage(e));
      setBusy(false);
    }
  };

  return (
    <dialog
      ref={dialog}
      aria-labelledby="confirm-title"
      onCancel={(event) => {
        event.preventDefault();
        if (!busy) onClose();
      }}
      className="m-auto w-96 rounded-lg border border-line-strong bg-raised p-5 text-fg shadow-2xl backdrop:bg-canvas/75"
    >
      <h2 id="confirm-title" className="text-lg font-semibold">
        {title}
      </h2>
      <p className="mt-1.5 text-muted">{message}</p>
      {error && <p className="mt-3 text-sm text-danger">{error}</p>}
      <div className="mt-5 flex justify-end gap-2">
        <Button ref={cancel} disabled={busy} onClick={onClose}>
          Cancel
        </Button>
        <Button variant="danger" disabled={busy} onClick={confirm}>
          {confirmLabel}
        </Button>
      </div>
    </dialog>
  );
}
