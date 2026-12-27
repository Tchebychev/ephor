import { useEffect, useId, useRef, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Globe2, X } from "lucide-react";

import { api } from "../../api/client";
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
  enabled,
  existingProjectSlugs,
  projectsLoading,
  projectsError,
  onClose,
  onImported,
}: {
  organization: Organization;
  provider: PublicScmProvider;
  enabled: boolean;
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
  const [url, setUrl] = useState("");
  const [providerError, setProviderError] = useState<string | null>(null);
  const [projectSlug, setProjectSlug] = useState("");
  const [projectName, setProjectName] = useState("");
  const [subpath, setSubpath] = useState("");
  const [probedUrl, setProbedUrl] = useState<string | null>(null);

  const probeMutation = useMutation({
    mutationFn: (payload: PublicScmProbeRequest) =>
      api.probePublicRepository(organization.slug, payload),
    onSuccess: (_probe, payload) => setProbedUrl(payload.url.trim()),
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
      });
    },
    onSuccess: (response) => {
      onImported(
        `${response.project.name} (${response.project.slug}) importé depuis ${response.repo_full_name}.`,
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
  const providerName = provider === "github" ? "GitHub" : "GitLab";
  const canImport =
    enabled &&
    Boolean(probe) &&
    probe?.is_stale === false &&
    !pending &&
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
          enabled={enabled}
          provider={provider}
          url={url}
          pending={pending}
          probing={probeMutation.isPending}
          probe={probe}
          projectName={projectName}
          projectSlug={projectSlug}
          subpath={subpath}
          urlInputRef={urlInputRef}
          onUrlChange={(value) => {
            setUrl(value);
            setProbedUrl(null);
            setProviderError(null);
            probeMutation.reset();
            importMutation.reset();
          }}
          onProbe={startProbe}
          onProjectNameChange={setProjectName}
          onProjectSlugChange={setProjectSlug}
          onSubpathChange={setSubpath}
        />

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
        />

        <PublicRepositoryImportActions
          pending={pending}
          importing={importMutation.isPending}
          canImport={canImport}
          onCancel={closeIfIdle}
          onImport={() => importMutation.mutate()}
        />
      </div>
    </dialog>
  );
}
