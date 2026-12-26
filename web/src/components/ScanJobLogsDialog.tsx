import { useEffect, useId, useRef, type UIEvent } from "react";
import { LockKeyhole, Terminal, X } from "lucide-react";

import type { ScanJobResponse } from "../types/domain";
import { formatTimestamp, gitReferenceLabel } from "../types/domain";
import { useScanJobLogs } from "./useScanJobLogs";

interface ScanJobLogsDialogProps {
  organizationSlug: string;
  projectSlug: string;
  job: ScanJobResponse;
  onClose: () => void;
}

export function ScanJobLogsDialog({
  organizationSlug,
  projectSlug,
  job,
  onClose,
}: ScanJobLogsDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const logListRef = useRef<HTMLDivElement>(null);
  const shouldFollowLogsRef = useRef(true);
  const titleId = useId();
  const { entries, streamState, connectionText } = useScanJobLogs(
    organizationSlug,
    projectSlug,
    job.id,
  );

  useEffect(() => {
    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const dialog = dialogRef.current;
    if (dialog && !dialog.open) dialog.showModal();
    closeButtonRef.current?.focus();

    return () => {
      if (dialog?.open) dialog.close();
      if (previousFocus?.isConnected) previousFocus.focus();
    };
  }, []);

  useEffect(() => {
    if (shouldFollowLogsRef.current && logListRef.current) {
      logListRef.current.scrollTop = logListRef.current.scrollHeight;
    }
  }, [entries]);

  const handleLogScroll = (event: UIEvent<HTMLDivElement>) => {
    const element = event.currentTarget;
    shouldFollowLogsRef.current =
      element.scrollHeight - element.scrollTop - element.clientHeight < 48;
  };

  return (
    <dialog
      ref={dialogRef}
      className="cc-dialog cc-scan-job-logs-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      data-testid="scan-job-logs-dialog"
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div className="cc-scan-job-logs-panel">
        <header className="cc-scan-job-terminal-bar" data-testid="scan-job-logs-terminal-bar">
          <span className="cc-scan-job-terminal-controls" aria-hidden="true">
            <span className="is-close" />
            <span className="is-minimize" />
            <span className="is-maximize" />
          </span>
          <span className="cc-scan-job-terminal-app">
            <Terminal size={14} aria-hidden="true" />
            ephor · sortie d’analyse
          </span>
          <span className="cc-scan-job-logs-readonly">
            <LockKeyhole size={12} aria-hidden="true" />
            Lecture seule
          </span>
          <button
            ref={closeButtonRef}
            type="button"
            className="cc-btn cc-scan-job-logs-close"
            data-testid="scan-job-logs-close"
            aria-label="Fermer les logs"
            onClick={onClose}
          >
            <X size={14} aria-hidden="true" />
          </button>
        </header>

        <div className="cc-scan-job-terminal-heading">
          <div>
            <h2 id={titleId}>Logs de l’analyse serveur</h2>
            <p>
              <span className="cc-scan-job-terminal-ref">REF</span>
              <code>{gitReferenceLabel(job.git_ref)}</code>
            </p>
          </div>
        </div>

        <p
          className="cc-scan-job-logs-connection"
          role={streamState.kind === "error" ? "alert" : "status"}
          aria-live="polite"
          data-testid="scan-job-logs-connection"
        >
          <span className={`cc-scan-job-logs-indicator is-${streamState.kind}`} aria-hidden="true" />
          {connectionText}
        </p>

        <div
          ref={logListRef}
          className="cc-scan-job-log-list"
          role="log"
          aria-label="Événements de l’analyse"
          aria-live="polite"
          aria-relevant="additions"
          onScroll={handleLogScroll}
        >
          {entries.map((entry, index) => {
            const levelLabel = entry.level === "warning" ? "WARN" : entry.level.toUpperCase();
            return (
              <div
                key={entry.id}
                className="cc-scan-job-log-entry"
                data-level={entry.level}
                data-testid="scan-job-log-entry"
              >
                <span
                  className="cc-scan-job-log-line-number"
                  data-testid="scan-job-log-line-number"
                  aria-hidden="true"
                >
                  {String(index + 1).padStart(3, "0")}
                </span>
                <time dateTime={entry.created_at}>{formatTimestamp(entry.created_at)}</time>
                <span className="cc-scan-job-log-level" data-testid="scan-job-log-level">
                  [{levelLabel}]
                </span>
                <span className="cc-scan-job-log-message">{entry.message}</span>
              </div>
            );
          })}
          {entries.length === 0 && streamState.kind !== "error" && (
            <p className="cc-scan-job-logs-empty">
              Aucun log conservé pour cette analyse (rétention expirée ou analyse antérieure à cette
              fonctionnalité).
            </p>
          )}
        </div>

        <footer className="cc-scan-job-logs-footer">
          <span className="cc-scan-job-terminal-prompt" aria-hidden="true">
            &gt;
          </span>
          <span className="cc-scan-job-terminal-footer-text">
            Flux structuré en lecture seule · sorties brutes masquées.
          </span>
          <button type="button" className="cc-btn" onClick={onClose}>
            Fermer
          </button>
        </footer>
      </div>
    </dialog>
  );
}
