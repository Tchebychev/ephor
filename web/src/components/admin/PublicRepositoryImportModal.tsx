import { useEffect, useId, useRef, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Globe2, X } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type {
  Organization,
  PublicScmProvider,
  PublicScmProbeRequest,
} from "../../types/domain";
import { createUniqueSlug } from "../../utils/slug";
import {
  PublicRepositoryProbePanel,
  publicRepositoryName,
} from "./PublicRepositoryProbePanel";
import { PublicRepositoryImportActions } from "./PublicRepositoryImportActions";
import { PublicRepositoryImportFeedback } from "./PublicRepositoryImportFeedback";

export function PublicRepositoryImportModal({
  organization,
  provider,
  existingProjectSlugs,
  projectsLoading,
  projectsError,
  onClose,
  onImported,
}: {
  organization: Organization;
  provider: PublicScmProvider;
  existingProjectSlugs: string[] | null;
  projectsLoading: boolean;
  projectsError: boolean;
  onClose: () => void;
  onImported: (message: string) => void;
}) {
  const queryClient = useQueryClient();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const urlInputRef = useRef<HTMLInputElement>(null);
  const titleId = useId();
  const descriptionId = useId();
  const initialScanDescriptionId = useId();
  const [url, setUrl] = useState("");
  const [providerError, setProviderError] = useState<string | null>(null);
  const [projectSlug, setProjectSlug] = useState("");
  const [projectName, setProjectName] = useState("");
  const [subpath, setSubpath] = useState("");
  const [triggerInitialScan, setTriggerInitialScan] = useState(false);
  const [probedUrl, setProbedUrl] = useState<string | null>(null);
  const [retryDeadline, setRetryDeadline] = useState<number | null>(null);
  const [retryAfterRemaining, setRetryAfterRemaining] = useState<number | null>(null);

  const probeMutation = useMutation({
    mutationFn: (payload: PublicScmProbeRequest) =>
      api.probePublicRepository(organization.slug, payload),
    onSuccess: (probe, payload) => {
      setProbedUrl(payload.url.trim());
      if (!probe.default_branch) setTriggerInitialScan(false);
    },
  });
  const importMutation = useMutation({
    mutationFn: async () => {
      const currentProbe = probeMutation.data;
      const normalizedUrl = url.trim();
      if (!currentProbe || probedUrl !== normalizedUrl || currentProbe.is_stale) {
        throw new Error("Vérifiez à nouveau le dépôt avant de l’importer.");
      }
      if (!existingProjectSlugs) {
        throw new Error("Impossible de vérifier les slugs de projets existants.");
      }
      const fallbackName = publicRepositoryName(currentProbe.repo_full_name);
      const displayName = projectName.trim() || fallbackName;
      const slug =
        projectSlug.trim() ||
        createUniqueSlug(displayName, existingProjectSlugs);

      return api.importPublicRepository(organization.slug, {
        url: normalizedUrl,
        slug,
        name: displayName,
        subpath: subpath.trim() || null,
        trigger_initial_scan: triggerInitialScan,
      });
    },
    onSuccess: (response) => {
      const importedMessage = `${response.project.name} (${response.project.slug}) importé depuis ${response.repo_full_name}`;
      const scanJobCount = response.scan_job_ids?.length ?? 0;
      onImported(
        scanJobCount > 0
          ? `${importedMessage}. ${
              scanJobCount === 1
                ? "1 analyse serveur initiale mise en file."
                : `${scanJobCount} analyses serveur initiales mises en file.`
            }`
          : triggerInitialScan
            ? `${importedMessage}, mais l’analyse serveur initiale n’a pas été mise en file. Vous pourrez la lancer depuis Analyses serveur.`
            : `${importedMessage}.`,
      );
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

  const probe = probedUrl === url.trim() ? probeMutation.data : undefined;
  const pending = probeMutation.isPending || importMutation.isPending;
  const error = importMutation.error ?? probeMutation.error;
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
    const updateRemaining = () => {
      setRetryAfterRemaining(Math.max(0, Math.ceil((retryDeadline - Date.now()) / 1000)));
    };
    updateRemaining();
    const timer = window.setInterval(updateRemaining, 1000);
    return () => window.clearInterval(timer);
  }, [retryDeadline]);
  const retryBlocked = retryAfterRemaining !== null && retryAfterRemaining > 0;
  const providerName = provider === "github" ? "GitHub" : "GitLab";
  const canImport =
    Boolean(probe) &&
    probe?.is_stale === false &&
    !pending &&
    !retryBlocked &&
    !projectsLoading &&
    !projectsError &&
    existingProjectSlugs !== null;

  function closeIfIdle() {
    if (!pending) onClose();
  }

  function startProbe(forceRefresh: boolean) {
    const normalizedUrl = url.trim();
    if (!normalizedUrl) return;
    importMutation.reset();
    setProbedUrl(null);
    probeMutation.reset();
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
    probeMutation.mutate({ url: normalizedUrl, force_refresh: forceRefresh });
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

        <PublicRepositoryProbePanel
          provider={provider}
          url={url}
          pending={pending}
          probing={probeMutation.isPending}
          retryBlocked={retryBlocked}
          probe={probe}
          projectName={projectName}
          projectSlug={projectSlug}
          subpath={subpath}
          urlInputRef={urlInputRef}
          onUrlChange={(value) => {
            setUrl(value);
            setProbedUrl(null);
            setTriggerInitialScan(false);
            setProviderError(null);
            probeMutation.reset();
            importMutation.reset();
          }}
          onProbe={startProbe}
          onProjectNameChange={setProjectName}
          onProjectSlugChange={setProjectSlug}
          onSubpathChange={setSubpath}
        />

        {probe && !probe.is_stale && (
          <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <input
                type="checkbox"
                data-testid="public-repository-initial-scan"
                aria-describedby={initialScanDescriptionId}
                checked={triggerInitialScan}
                disabled={pending || !probe.default_branch}
                onChange={(event) => setTriggerInitialScan(event.currentTarget.checked)}
              />
              Lancer une analyse serveur initiale sur la branche par défaut après l’import
            </label>
            <p
              id={initialScanDescriptionId}
              style={{ margin: 0, color: "var(--text-muted)" }}
            >
              {probe.default_branch
                ? "Ephor la lancera sans dépendre d’un pipeline CI configuré dans le dépôt."
                : "Aucune branche par défaut n’est disponible pour l’analyse serveur initiale."}
            </p>
          </div>
        )}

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
          projectsLoading={projectsLoading}
          projectsError={projectsError}
          retryAfterRemaining={retryAfterRemaining}
          onRetry={() => {
            if (importMutation.isError) {
              importMutation.mutate();
            } else {
              startProbe(false);
            }
          }}
        />

        <PublicRepositoryImportActions
          pending={pending}
          importing={importMutation.isPending}
          canImport={canImport}
          retryBlocked={retryBlocked}
          onCancel={closeIfIdle}
          onImport={() => importMutation.mutate()}
        />
      </div>
    </dialog>
  );
}
