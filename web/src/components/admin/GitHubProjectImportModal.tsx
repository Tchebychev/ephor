import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Download, Lock, RefreshCw, Search, X } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type {
  GitHubImportableRepoResponse,
  GitHubInstallationResponse,
  Organization,
} from "../../types/domain";

export function GitHubProjectImportModal({
  organization,
  installation,
  onClose,
  onImported,
}: {
  organization: Organization;
  installation: GitHubInstallationResponse;
  onClose: () => void;
  onImported: (message: string) => void;
}) {
  const queryClient = useQueryClient();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const titleId = useId();
  const descriptionId = useId();
  const [repoFilter, setRepoFilter] = useState("");
  const [selectedRepoIds, setSelectedRepoIds] = useState<Record<number, boolean>>({});
  const [slugOverrides, setSlugOverrides] = useState<Record<number, string>>({});
  const [triggerInitialScan, setTriggerInitialScan] = useState(installation.server_scan_enabled);
  const [importError, setImportError] = useState<string | null>(null);

  const reposQuery = useQuery({
    queryKey: ["github-repos", organization.slug, installation.id],
    queryFn: () =>
      api.listGitHubInstallationRepositories(organization.slug, installation.id),
    retry: false,
  });
  const repositories = reposQuery.data ?? [];
  const filteredRepos = useMemo(() => {
    const query = repoFilter.trim().toLowerCase();
    if (!query) return repositories;
    return repositories.filter(
      (repo) =>
        repo.full_name.toLowerCase().includes(query) ||
        String(repo.repository_id).includes(query) ||
        repo.default_branch.toLowerCase().includes(query),
    );
  }, [repoFilter, repositories]);
  const chosenRepos = repositories.filter(
    (repo) => !repo.already_imported && selectedRepoIds[repo.repository_id],
  );

  useEffect(() => {
    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const dialog = dialogRef.current;
    if (dialog && !dialog.open) dialog.showModal();
    searchInputRef.current?.focus();

    return () => {
      if (dialog?.open) dialog.close();
      if (previousFocus?.isConnected) previousFocus.focus();
    };
  }, []);

  const importMutation = useMutation({
    mutationFn: async () => {
      if (chosenRepos.length === 0) {
        throw new Error("Sélectionnez au moins un dépôt à importer.");
      }
      return api.importGitHubRepositories(organization.slug, installation.id, {
        repositories: chosenRepos.map((repo) => ({
          repository_id: repo.repository_id,
          repository_owner_id: repo.repository_owner_id,
          repo_full_name: repo.full_name,
          default_branch: repo.default_branch,
          slug: slugOverrides[repo.repository_id]?.trim() || null,
          name: repo.name,
        })),
        trigger_initial_scan: installation.server_scan_enabled && triggerInitialScan,
      });
    },
    onSuccess: (response) => {
      const scanJobCount = response.scan_job_ids?.length ?? 0;
      onImported(
        scanJobCount > 0
          ? `${response.imported.length} dépôt(s) importé(s) et ${scanJobCount} analyse(s) initiale(s) mise(s) en file.`
          : `${response.imported.length} dépôt(s) importé(s) et lié(s) sur repository_id immuable.`,
      );
      void queryClient.invalidateQueries({
        queryKey: ["github-links", organization.slug, installation.id],
      });
      void queryClient.invalidateQueries({
        queryKey: ["github-installations", organization.slug],
      });
      void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
      onClose();
    },
    onError: (error) => {
      setImportError(
        error instanceof ApiClientError || error instanceof Error
          ? error.message
          : "Erreur lors de l’import des dépôts.",
      );
    },
  });

  function toggleRepoSelection(repositoryId: number) {
    setSelectedRepoIds((current) => ({ ...current, [repositoryId]: !current[repositoryId] }));
  }

  const queryError = reposQuery.error
    ? reposQuery.error instanceof ApiClientError || reposQuery.error instanceof Error
      ? reposQuery.error.message
      : "Impossible de joindre l’API GitHub pour lister les dépôts."
    : null;

  return (
    <dialog
      ref={dialogRef}
      className="cc-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
      data-testid="github-project-import-dialog"
      style={{
        width: "min(64rem, calc(100vw - 2rem))",
        maxHeight: "calc(100vh - 2rem)",
        overflow: "auto",
      }}
      onCancel={(event) => {
        event.preventDefault();
        if (!importMutation.isPending) onClose();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget && !importMutation.isPending) onClose();
      }}
    >
      <div className="cc-dialog-panel">
        <div className="cc-dialog-header">
          <span className="cc-dialog-icon" aria-hidden="true">
            <Search size={16} />
          </span>
          <h2 id={titleId}>Parcourir les dépôts GitHub — {installation.name}</h2>
          <button
            type="button"
            className="cc-btn"
            aria-label="Fermer la fenêtre des dépôts"
            onClick={onClose}
            disabled={importMutation.isPending}
          >
            <X size={14} />
          </button>
        </div>
        <p id={descriptionId} className="cc-dialog-description">
          Choisissez les dépôts à importer comme projets Ephor.
        </p>

        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <input
            ref={searchInputRef}
            type="search"
            className="cc-input"
            aria-label="Filtrer les dépôts GitHub"
            placeholder="Filtrer un dépôt..."
            value={repoFilter}
            onChange={(event) => setRepoFilter(event.target.value)}
            style={{ flex: "1 1 220px" }}
          />
          <button
            type="button"
            className="cc-btn"
            onClick={() => void reposQuery.refetch()}
            disabled={reposQuery.isFetching}
          >
            <RefreshCw size={12} /> Actualiser
          </button>
        </div>

        {installation.server_scan_enabled && (
          <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12 }}>
            <input
              type="checkbox"
              data-testid="gh-import-initial-scan"
              checked={triggerInitialScan}
              onChange={(event) => setTriggerInitialScan(event.target.checked)}
            />
            Lancer une analyse initiale sur la branche par défaut après l’import
          </label>
        )}

        {importError && (
          <p role="alert" style={{ margin: 0, color: "var(--st-open-fg)", fontSize: 12 }}>
            {importError}
          </p>
        )}

        <div
          data-testid="gh-repo-import-card"
          style={{
            maxHeight: "42vh",
            minHeight: 100,
            overflow: "auto",
            border: "1px solid var(--border-subtle)",
            borderRadius: 6,
          }}
        >
          {reposQuery.isLoading ? (
            <div role="status" style={{ padding: 12, color: "var(--text-muted)", fontSize: 12 }}>
              Chargement des dépôts GitHub…
            </div>
          ) : queryError ? (
            <div role="alert" style={{ padding: 12, color: "var(--st-open-fg)", fontSize: 12 }}>
              {queryError}
            </div>
          ) : filteredRepos.length === 0 ? (
            <div role="status" style={{ padding: 12, color: "var(--text-muted)", fontSize: 12 }}>
              Aucun dépôt ne correspond à ce filtre.
            </div>
          ) : (
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Dépôt</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>ID immuable</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Branche défaut</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Slug projet</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Statut</th>
                </tr>
              </thead>
              <tbody>
                {filteredRepos.map((repo: GitHubImportableRepoResponse) => (
                  <tr
                    key={repo.repository_id}
                    style={{ borderBottom: "1px solid var(--border-row)" }}
                  >
                    <td style={{ padding: "8px" }}>
                      <label style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                        <input
                          type="checkbox"
                          disabled={repo.already_imported}
                          checked={Boolean(selectedRepoIds[repo.repository_id])}
                          onChange={() => toggleRepoSelection(repo.repository_id)}
                          aria-label={`Sélectionner ${repo.full_name}`}
                        />
                        <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
                          <strong style={{ color: "var(--text-strong)" }}>{repo.full_name}</strong>
                          {repo.private && <Lock size={11} style={{ color: "var(--text-muted)" }} />}
                        </span>
                      </label>
                    </td>
                    <td className="font-mono" style={{ padding: "8px", color: "var(--text-muted)" }}>
                      {repo.repository_id}
                    </td>
                    <td className="font-mono" style={{ padding: "8px" }}>
                      {repo.default_branch}
                    </td>
                    <td style={{ padding: "8px" }}>
                      {repo.already_imported ? (
                        <span className="font-mono" style={{ color: "var(--text-muted)" }}>
                          {repo.linked_project_slug ?? "—"}
                        </span>
                      ) : (
                        <input
                          className="cc-input font-mono"
                          aria-label={`Slug Ephor pour ${repo.full_name}`}
                          style={{ padding: "4px 7px", fontSize: 12, width: 160 }}
                          placeholder={repo.name.toLowerCase()}
                          value={slugOverrides[repo.repository_id] ?? ""}
                          onChange={(event) =>
                            setSlugOverrides((current) => ({
                              ...current,
                              [repo.repository_id]: event.target.value,
                            }))
                          }
                        />
                      )}
                    </td>
                    <td style={{ padding: "8px" }}>
                      {repo.already_imported ? (
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 4, color: "var(--st-mitigated-fg)", fontSize: 12 }}>
                          <CheckCircle2 size={12} /> Importé
                        </span>
                      ) : (
                        <span style={{ color: "var(--text-muted)", fontSize: 12 }}>Disponible</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div style={{ color: "var(--text-muted)", fontSize: 11.5 }}>
          {chosenRepos.length} dépôt(s) sélectionné(s) · {filteredRepos.length} affiché(s)
        </div>

        <div className="cc-dialog-actions" style={{ marginTop: 8 }}>
          <button
            type="button"
            className="cc-btn"
            onClick={onClose}
            disabled={importMutation.isPending}
          >
            Fermer
          </button>
          <button
            type="button"
            className="cc-btn cc-btn-primary"
            data-testid="gh-import-selected-btn"
            disabled={chosenRepos.length === 0 || importMutation.isPending}
            onClick={() => importMutation.mutate()}
          >
            <Download size={12} />{" "}
            {importMutation.isPending
              ? "Import en cours…"
              : `Importer (${chosenRepos.length})`}
          </button>
        </div>
      </div>
    </dialog>
  );
}
