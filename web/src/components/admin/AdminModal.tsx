import { useEffect, useId, useRef, type ReactNode } from "react";
import { X } from "lucide-react";

export interface AdminModalProps {
  open: boolean;
  title: string;
  description?: ReactNode;
  children: ReactNode;
  onClose: () => void;
  busy?: boolean;
  showHeader?: boolean;
  testId?: string;
}

export function AdminModal({
  open,
  title,
  description,
  children,
  onClose,
  busy = false,
  showHeader = true,
  testId,
}: AdminModalProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const descriptionId = useId();

  useEffect(() => {
    if (!open) return;

    const dialog = dialogRef.current;
    if (!dialog) return;

    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!dialog.open) dialog.showModal();
    const focusFrame = window.requestAnimationFrame(() => {
      if (!dialog.open) return;
      const initialFocus = dialog.querySelector<HTMLElement>("[data-admin-modal-initial-focus]");
      (initialFocus ?? closeButtonRef.current)?.focus();
    });

    return () => {
      window.cancelAnimationFrame(focusFrame);
      if (dialog.open) dialog.close();
      if (previousFocus?.isConnected) previousFocus.focus();
    };
  }, [open]);

  if (!open) return null;

  const close = () => {
    if (!busy) onClose();
  };

  return (
    <dialog
      ref={dialogRef}
      className="cc-dialog cc-admin-dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={description ? descriptionId : undefined}
      data-testid={testId}
      onCancel={(event) => {
        event.preventDefault();
        close();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) close();
      }}
    >
      <div className="cc-dialog-panel cc-admin-dialog-panel">
        <header
          className={`cc-admin-dialog-header${showHeader ? "" : " cc-admin-dialog-header-compact"}`}
        >
          <div className="cc-admin-dialog-heading">
            <h2 id={titleId} className={showHeader ? undefined : "sr-only"}>
              {title}
            </h2>
            {description && (
              <p id={descriptionId} className="cc-dialog-description">
                {description}
              </p>
            )}
          </div>
          <button
            ref={closeButtonRef}
            type="button"
            className="cc-btn cc-admin-dialog-close"
            aria-label="Fermer"
            disabled={busy}
            onClick={close}
          >
            <X size={15} aria-hidden="true" />
          </button>
        </header>
        <div className="cc-admin-dialog-content">{children}</div>
      </div>
    </dialog>
  );
}
