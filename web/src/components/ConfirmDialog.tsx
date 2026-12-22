import { useEffect, useId, useRef, type ReactNode } from "react";
import { AlertTriangle } from "lucide-react";

export interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: ReactNode;
  confirmLabel: string;
  pendingLabel?: string;
  pending?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmDialog(props: ConfirmDialogProps) {
  if (!props.open) return null;
  return <ConfirmDialogModal {...props} />;
}

function ConfirmDialogModal({
  title,
  description,
  confirmLabel,
  pendingLabel = "Traitement…",
  pending = false,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const cancelBtnRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const descId = useId();

  useEffect(() => {
    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const dialog = dialogRef.current;
    if (dialog && !dialog.open) {
      dialog.showModal();
    }
    cancelBtnRef.current?.focus();

    return () => {
      if (dialog?.open) {
        dialog.close();
      }
      if (previousFocus?.isConnected) {
        previousFocus.focus();
      }
    };
  }, []);

  return (
    <dialog
      ref={dialogRef}
      className="cc-dialog"
      role="alertdialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descId}
      onCancel={(event) => {
        event.preventDefault();
        if (!pending) onCancel();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget && !pending) {
          onCancel();
        }
      }}
    >
      <div className="cc-dialog-panel">
        <div className="cc-dialog-header">
          <span className="cc-dialog-icon" aria-hidden="true">
            <AlertTriangle size={16} />
          </span>
          <h2 id={titleId}>{title}</h2>
        </div>
        <p id={descId} className="cc-dialog-description">
          {description}
        </p>
        <div className="cc-dialog-actions">
          <button
            ref={cancelBtnRef}
            type="button"
            className="cc-btn"
            data-testid="confirm-dialog-cancel"
            disabled={pending}
            onClick={onCancel}
          >
            Annuler
          </button>
          <button
            type="button"
            className="cc-btn cc-btn-danger"
            data-testid="confirm-dialog-confirm"
            disabled={pending}
            onClick={onConfirm}
          >
            {pending ? pendingLabel : confirmLabel}
          </button>
        </div>
      </div>
    </dialog>
  );
}
