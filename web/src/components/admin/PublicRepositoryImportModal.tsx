import { useEffect, useId, useRef, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Globe2, X } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { Organization, PublicScmProvider } from "../../types/domain";
import { PublicRepositoryImportActions } from "./PublicRepositoryImportActions";
import { PublicRepositoryImportFeedback } from "./PublicRepositoryImportFeedback";

export function PublicRepositoryImportModal({
  organization,
  provider,
  onClose,
  onImported,
}: {
  organization: Organization;
  provider: PublicScmProvider;
  onClose: () => void;
  onImported: (message: string) => void;
}) {
  const queryClient = useQueryClient();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const urlInputRef = useRef<HTMLInputElement>(null);
  const titleId = useId();
  const descriptionId = useId();
  const urlInputId = useId();
  const [url, setUrl] = useState("");
  const [providerError, setProviderError] = useState<string | null>(null);
  const [retryDeadline, setRetryDeadline] = useState<number | null>(null);
  const [retryAfterRemaining, setRetryAfterRemaining] = useState<number | null>(null);

  const importMutation = useMutation({
    mutationFn: async () => {
      const response = await api.importPublicRepository(organization.slug, { url: url.trim() });
      if (!response.scan_job_ids || response.scan_job_ids.length !== 1) {
        throw new Error("Le projet a été importé, mais son analyse initiale n’a pas été mise en file.");
      }
      return response;
    },
    onSuccess: (response) => {
      const importedMessage = `${response.project.name} (${response.project.slug}) importé depuis ${response.repo_full_name}`;
      onImported(`${importedMessage}. Analyse serveur initiale mise en file.`);
      void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["public-scm-settings", organization.slug] });
      onClose();
    },
  });

  useEffect(() => {
    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const dialog = dialogRef.current;
    if (dialog && !dialog.open) dialog.showModal();
    urlInputRef.current?.focus();
    return () => {
      if (dialog?.open) dialog.close();
      if (previousFocus?.isConnected) previousFocus.focus();
    };
  }, []);

  const pending = importMutation.isPending;
  const error = importMutation.error;
  useEffect(() => {
    const retryAfterSecs = error instanceof ApiClientError ? error.retryAfterSecs : null;
    if (retryAfterSecs === null) {
      setRetryDeadline(null);
      setRetryAfterRemaining(null);
      return;
    }

    const deadline = Date.now() + retryAfterSecs * 1000;
    setRetryDeadline(deadline);
    setRetryAfterRemaining(retryAfterSecs);
  }, [error]);
  useEffect(() => {
    if (retryDeadline === null) return;
    let timer: number | undefined;
    const updateRemaining = () => {
      const remaining = Math.max(0, Math.ceil((retryDeadline - Date.now()) / 1000));
      setRetryAfterRemaining(remaining);
      if (remaining <= 0 && timer !== undefined) {
        window.clearInterval(timer);
        timer = undefined;
      }
      return remaining;
    };
    if (updateRemaining() <= 0) return;
    timer = window.setInterval(updateRemaining, 1000);
    return () => {
      if (timer !== undefined) window.clearInterval(timer);
    };
  }, [retryDeadline]);
  const retryBlocked = retryAfterRemaining !== null && retryAfterRemaining > 0;
  const providerName = provider === "github" ? "GitHub" : "GitLab";
  const canImport = Boolean(url.trim()) && !pending && !retryBlocked;

  function closeIfIdle() {
    if (!pending) onClose();
  }

  function startImport() {
    const normalizedUrl = url.trim();
    if (!normalizedUrl || pending || retryBlocked) return;
    importMutation.reset();
    setProviderError(null);
    const expectedHost = provider === "github" ? "github.com" : "gitlab.com";
    const expectedProvider = provider === "github" ? "GitHub.com" : "GitLab.com";
    let matchesProvider = false;
    try {
      const parsedUrl = new URL(normalizedUrl);
      matchesProvider =
        parsedUrl.protocol === "https:" &&
        parsedUrl.hostname.toLowerCase() === expectedHost &&
        !parsedUrl.username &&
        !parsedUrl.password;
    } catch {
      matchesProvider = false;
    }
    if (!matchesProvider) {
      setProviderError(`Cette section attend une URL ${expectedProvider}.`);
      return;
    }
    importMutation.mutate();
  }

  return (
    <dialog
      ref={dialogRef}
      className="cc-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
      data-testid="public-repository-import-dialog"
      style={{
        width: "min(46rem, calc(100vw - 2rem))",
        maxHeight: "calc(100vh - 2rem)",
        overflow: "auto",
      }}
      onCancel={(event) => {
        event.preventDefault();
        closeIfIdle();
      }}
      onKeyDown={(event) => {
        if (event.key === "Escape" && !pending) {
          event.preventDefault();
          onClose();
        }
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) closeIfIdle();
      }}
    >
      <div className="cc-dialog-panel">
        <div className="cc-dialog-header">
          <span className="cc-dialog-icon" aria-hidden="true">
            <Globe2 size={16} />
          </span>
          <h2 id={titleId}>Importer un dépôt public {providerName}</h2>
          <button
            type="button"
            className="cc-btn"
            aria-label="Fermer l’import d’un dépôt public"
            onClick={closeIfIdle}
            disabled={pending}
          >
            <X size={14} />
          </button>
        </div>
        <p id={descriptionId} className="cc-dialog-description">
          Ephor vérifiera l’accès Git anonyme et l’identité immuable du dépôt {providerName} avant
          de créer le projet.
        </p>

        <form
          data-testid="public-repository-import-form"
          onSubmit={(event) => {
            event.preventDefault();
            startImport();
          }}
          style={{ display: "flex", flexDirection: "column", gap: 8 }}
        >
          <label htmlFor={urlInputId} style={{ fontSize: 12 }}>
            URL {providerName}.com
          </label>
          <input
            ref={urlInputRef}
            id={urlInputId}
            type="url"
            className="cc-input font-mono"
            data-testid="public-repository-url"
            placeholder={
              provider === "github"
                ? "https://github.com/owner/repository"
                : "https://gitlab.com/group/project"
            }
            value={url}
            onChange={(event) => {
              setUrl(event.currentTarget.value);
              setProviderError(null);
              importMutation.reset();
            }}
            disabled={pending}
            required
          />
          <p style={{ margin: 0, color: "var(--text-muted)", fontSize: 12 }}>
            Le projet reprend le nom du dépôt, inclut tous ses répertoires et lance une analyse
            serveur initiale après vérification de son identité.
          </p>
        </form>

        {providerError && (
          <p
            role="alert"
            data-testid="public-repository-provider-error"
            style={{ margin: 0, color: "var(--st-open-fg)", fontSize: 12 }}
          >
            {providerError}
          </p>
        )}
        <PublicRepositoryImportFeedback
          error={error}
          retryAfterRemaining={retryAfterRemaining}
          onRetry={startImport}
        />

        <PublicRepositoryImportActions
          pending={pending}
          importing={importMutation.isPending}
          canImport={canImport}
          retryBlocked={retryBlocked}
          onCancel={closeIfIdle}
          onImport={startImport}
        />
      </div>
    </dialog>
  );
}
