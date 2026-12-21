import { useEffect, useId, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, RefreshCw, Search } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type {
  GitLabBrowseProject,
  GitLabConnectionResponse,
  Organization,
} from "../../types/domain";

const PROJECTS_PER_PAGE = 100;

async function browseAllProjects(
  organizationSlug: string,
  connectionId: string,
  search: string,
): Promise<GitLabBrowseProject[]> {
  const projects: GitLabBrowseProject[] = [];
  for (let page = 1; ; page += 1) {
    const batch = await api.browseGitLabProjects(organizationSlug, connectionId, {
      search: search || undefined,
      page,
      per_page: PROJECTS_PER_PAGE,
    });
    projects.push(...batch);
    if (batch.length < PROJECTS_PER_PAGE) return projects;
  }
}

function parseProjectIds(raw: string): number[] | null {
  const value = raw.trim();
  if (!value) return [];
  const ids: number[] = [];
  for (const part of value.split(",")) {
    const token = part.trim();
    if (!token) continue;
    const id = Number.parseInt(token, 10);
    if (!Number.isSafeInteger(id) || id <= 0) return null;
    ids.push(id);
  }
  return ids;
}

export function GitLabProjectImportModal({
  organization,
  connection,
  onClose,
  onImported,
}: {
  organization: Organization;
  connection: GitLabConnectionResponse;
  onClose: () => void;
  onImported: (message: string) => void;
}) {
  const queryClient = useQueryClient();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const selectAllRef = useRef<HTMLInputElement>(null);
  const titleId = useId();
  const descriptionId = useId();
  const [searchValue, setSearchValue] = useState("");
  const [submittedSearch, setSubmittedSearch] = useState("");
  const [selectedProjectIds, setSelectedProjectIds] = useState<number[]>([]);
  const [mrNoteMode, setMrNoteMode] = useState<"inherit" | "enabled" | "disabled">("inherit");
  const [subpath, setSubpath] = useState("");
  const [allowedSourceProjectIdsCsv, setAllowedSourceProjectIdsCsv] = useState("");
  const [requireProtectedRef, setRequireProtectedRef] = useState(false);
  const [triggerInitialScan, setTriggerInitialScan] = useState(connection.server_scan_enabled);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "error"; message: string } | null>(null);

  const projectsQuery = useQuery({
    queryKey: [
      "gitlab-remote-projects",
      organization.slug,
      connection.id,
      submittedSearch,
    ],
    queryFn: () => browseAllProjects(organization.slug, connection.id, submittedSearch),
    retry: false,
  });

  const projects = projectsQuery.data ?? [];
  const normalizedSearch = searchValue.trim().toLowerCase();
  const filteredProjects = projects.filter(
    (project) =>
      !normalizedSearch ||
      project.name.toLowerCase().includes(normalizedSearch) ||
      project.path_with_namespace.toLowerCase().includes(normalizedSearch),
  );
  const selectableProjectIds = filteredProjects
    .filter((project) => !project.already_imported)
    .map((project) => project.gitlab_project_id);
  const selectedIds = new Set(selectedProjectIds);
  const allVisibleSelected =
    selectableProjectIds.length > 0 &&
    selectableProjectIds.every((projectId) => selectedIds.has(projectId));
  const someVisibleSelected = selectableProjectIds.some((projectId) => selectedIds.has(projectId));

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

  useEffect(() => {
    if (selectAllRef.current) {
      selectAllRef.current.indeterminate = someVisibleSelected && !allVisibleSelected;
    }
  }, [allVisibleSelected, someVisibleSelected]);

  const importMutation = useMutation({
    mutationFn: async () => {
      if (selectedProjectIds.length === 0) {
        throw new Error("Sélectionnez au moins un projet à importer.");
      }
      const allowedSourceProjectIds = parseProjectIds(allowedSourceProjectIdsCsv);
      if (allowedSourceProjectIds === null) {
        throw new Error("Les IDs de projets sources doivent être des nombres positifs séparés par des virgules.");
      }
      const mrNoteEnabled =
        mrNoteMode === "inherit" ? null : mrNoteMode === "enabled";

      return api.importGitLabProjects(organization.slug, connection.id, {
        projects: selectedProjectIds.map((gitlabProjectId) => ({
          gitlab_project_id: gitlabProjectId,
          subpath: subpath.trim() || null,
          mr_note_enabled: mrNoteEnabled,
          require_protected_ref: requireProtectedRef,
          allowed_source_project_ids: allowedSourceProjectIds,
        })),
        trigger_initial_scan: connection.server_scan_enabled && triggerInitialScan,
      });
    },
    onSuccess: (response) => {
      const importCount = response.imported.length;
      const scanJobCount = response.scan_job_ids?.length ?? 0;
      onImported(
        scanJobCount > 0
          ? `${importCount} projet(s) importé(s) et ${scanJobCount} analyse(s) initiale(s) en file.`
          : `${importCount} projet(s) importé(s) avec liaison GitLab immuable.`,
      );
      void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["gitlab-connections", organization.slug] });
      onClose();
    },
    onError: (error) => {
      setFeedback({
        kind: "error",
        message:
          error instanceof ApiClientError || error instanceof Error
            ? error.message
            : "Échec de l’import GitLab.",
      });
    },
  });

  function toggleProject(projectId: number, checked: boolean) {
    setSelectedProjectIds((previous) =>
      checked
        ? previous.includes(projectId)
          ? previous
          : [...previous, projectId]
        : previous.filter((id) => id !== projectId),
    );
  }

  function toggleAllVisibleProjects(checked: boolean) {
    setSelectedProjectIds((previous) => {
      const next = new Set(previous);
      for (const projectId of selectableProjectIds) {
        if (checked) next.add(projectId);
        else next.delete(projectId);
      }
      return [...next];
    });
  }

  const errorMessage = projectsQuery.error
    ? projectsQuery.error instanceof ApiClientError || projectsQuery.error instanceof Error
      ? projectsQuery.error.message
      : "Impossible d’interroger l’API GitLab."
    : null;

  return (
    <dialog
      ref={dialogRef}
      className="cc-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
      data-testid="gitlab-project-list-dialog"
      style={{
        width: "min(52rem, calc(100vw - 2rem))",
        maxHeight: "calc(100vh - 2rem)",
        overflow: "auto",
      }}
      onCancel={(event) => {
        event.preventDefault();
        if (!importMutation.isPending) onClose();
      }}
      onKeyDown={(event) => {
        if (event.key === "Escape" && !importMutation.isPending) {
          event.preventDefault();
          onClose();
        }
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
          <h2 id={titleId}>Projets GitLab — {connection.display_name}</h2>
        </div>
        <p id={descriptionId} className="cc-dialog-description">
          Choisissez un ou plusieurs projets de cette connexion, puis configurez leur import.
        </p>

        <div
          style={{
            display: "flex",
            flexDirection: "column",
            gap: 3,
            marginBottom: 8,
            padding: "9px 10px",
            border: "1px solid var(--border-subtle)",
            borderRadius: 6,
            background: "var(--bg-canvas)",
          }}
        >
          <strong style={{ color: "var(--text-strong)" }}>{connection.display_name}</strong>
          <span className="font-mono" style={{ color: "var(--text-muted)", fontSize: 11.5 }}>
            {connection.base_url}
          </span>
        </div>

        <form
          onSubmit={(event) => {
            event.preventDefault();
            setSubmittedSearch(searchValue.trim());
          }}
          style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}
        >
          <input
            ref={searchInputRef}
            type="search"
            className="cc-input"
            data-testid="gitlab-modal-project-search"
            aria-label="Rechercher un projet GitLab"
            placeholder="Rechercher un projet…"
            value={searchValue}
            onChange={(event) => setSearchValue(event.target.value)}
            style={{ flex: "1 1 220px" }}
          />
          <button type="submit" className="cc-btn">
            <Search size={12} /> Filtrer
          </button>
          <button
            type="button"
            className="cc-btn"
            onClick={() => void projectsQuery.refetch()}
            disabled={projectsQuery.isFetching}
          >
            <RefreshCw size={12} /> Actualiser
          </button>
        </form>

        <div
          style={{
            maxHeight: "32vh",
            minHeight: 100,
            overflow: "auto",
            border: "1px solid var(--border-subtle)",
            borderRadius: 6,
          }}
        >
          {projectsQuery.isLoading ? (
            <div role="status" style={{ padding: 12, fontSize: 12, color: "var(--text-muted)" }}>
              Chargement des projets de {connection.display_name}…
            </div>
          ) : errorMessage ? (
            <div role="alert" style={{ padding: 12, fontSize: 12, color: "var(--st-open-fg)" }}>
              {errorMessage}
            </div>
          ) : filteredProjects.length === 0 ? (
            <div role="status" style={{ padding: 12, fontSize: 12, color: "var(--text-muted)" }}>
              Aucun projet ne correspond à cette recherche.
            </div>
          ) : (
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                  <th style={{ padding: "7px 8px" }}>
                    <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                      <input
                        ref={selectAllRef}
                        type="checkbox"
                        checked={allVisibleSelected}
                        disabled={selectableProjectIds.length === 0}
                        aria-label={`Tout sélectionner parmi ${selectableProjectIds.length} projets disponibles`}
                        data-testid="gitlab-modal-select-all"
                        onChange={(event) => toggleAllVisibleProjects(event.target.checked)}
                      />
                      <span style={{ fontSize: 11 }}>
                        Tout sélectionner ({selectableProjectIds.length})
                      </span>
                    </label>
                  </th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Projet</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>
                    Branche par défaut
                  </th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Statut</th>
                </tr>
              </thead>
              <tbody>
                {filteredProjects.map((project) => (
                  <tr
                    key={project.gitlab_project_id}
                    style={{ borderBottom: "1px solid var(--border-row)" }}
                  >
                    <td style={{ padding: "7px 8px" }}>
                      <input
                        type="checkbox"
                        disabled={project.already_imported}
                        checked={selectedIds.has(project.gitlab_project_id)}
                        onChange={(event) =>
                          toggleProject(project.gitlab_project_id, event.target.checked)
                        }
                        aria-label={`Sélectionner ${project.path_with_namespace}`}
                        data-testid={`gitlab-modal-project-checkbox-${project.gitlab_project_id}`}
                      />
                    </td>
                    <td style={{ padding: "7px 8px" }}>
                      <strong style={{ color: "var(--text-strong)" }}>{project.name}</strong>
                      <div className="font-mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
                        {project.path_with_namespace} · #{project.gitlab_project_id}
                      </div>
                    </td>
                    <td className="font-mono" style={{ padding: "7px 8px" }}>
                      {project.default_branch}
                    </td>
                    <td style={{ padding: "7px 8px", color: "var(--text-muted)" }}>
                      {project.already_imported
                        ? `Importé (${project.linked_project_slug})`
                        : "Disponible"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
          {selectedProjectIds.length} projet(s) sélectionné(s) · {filteredProjects.length} affiché(s)
        </div>

        <details>
          <summary style={{ cursor: "pointer", fontSize: 12, fontWeight: 600 }}>
            Options communes à la sélection
          </summary>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))",
              gap: 10,
              marginTop: 10,
            }}
          >
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11.5 }}>
              Commentaire de synthèse sur les merge requests
              <select
                className="cc-input"
                value={mrNoteMode}
                onChange={(event) =>
                  setMrNoteMode(event.target.value as "inherit" | "enabled" | "disabled")
                }
              >
                <option value="inherit">Hériter du réglage de la connexion</option>
                <option value="enabled">Activer le commentaire</option>
                <option value="disabled">Désactiver le commentaire</option>
              </select>
              <small style={{ color: "var(--text-muted)" }}>
                Publie un résumé des résultats d’analyse CI sur la merge request.
              </small>
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11.5 }}>
              IDs des projets sources autorisés (forks)
              <input
                className="cc-input font-mono"
                placeholder="Ex. 12345, 67890"
                value={allowedSourceProjectIdsCsv}
                onChange={(event) => setAllowedSourceProjectIdsCsv(event.target.value)}
              />
              <small style={{ color: "var(--text-muted)" }}>
                IDs numériques GitLab. Vide = les forks ne peuvent pas envoyer de résultats CI.
              </small>
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11.5 }}>
              Sous-dossier du monorepo (optionnel)
              <input
                className="cc-input font-mono"
                placeholder="Ex. services/api"
                value={subpath}
                onChange={(event) => setSubpath(event.target.value)}
              />
            </label>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5 }}>
              <input
                type="checkbox"
                checked={requireProtectedRef}
                onChange={(event) => setRequireProtectedRef(event.target.checked)}
              />
              Exiger une référence protégée (OIDC)
            </label>
          </div>
        </details>

        {connection.server_scan_enabled && (
          <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5 }}>
            <input
              type="checkbox"
              checked={triggerInitialScan}
              onChange={(event) => setTriggerInitialScan(event.target.checked)}
            />
            Lancer une analyse initiale après l’import
          </label>
        )}

        {feedback && (
          <p
            role="alert"
            data-testid="gitlab-import-modal-feedback"
            style={{ margin: 0, color: "var(--st-open-fg)", fontSize: 12 }}
          >
            {feedback.message}
          </p>
        )}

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
            data-testid="gitlab-modal-import-selected"
            disabled={selectedProjectIds.length === 0 || importMutation.isPending}
            onClick={() => importMutation.mutate()}
          >
            <Download size={12} />{" "}
            {importMutation.isPending
              ? "Import en cours…"
              : `Importer la sélection (${selectedProjectIds.length})`}
          </button>
        </div>
      </div>
    </dialog>
  );
}
