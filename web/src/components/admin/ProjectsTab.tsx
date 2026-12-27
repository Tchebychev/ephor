import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type { ProjectResponse } from "../../types/domain";
import {
  effectiveOrgRole,
  effectiveProjectRole,
  roleSatisfies,
  scmProviderLabel,
} from "../../types/domain";
import { ConfirmDialog } from "../ConfirmDialog";
import { PublicRepositoryImportModal } from "./PublicRepositoryImportModal";
import { PublicScmSettingsPanel } from "./PublicScmSettingsPanel";
import { ProjectEditorModal } from "./ProjectEditorModal";

const MAX_BULK_PROJECT_DELETE = 1000;

export function ProjectsTab({ me, organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const selectAllCheckboxRef = useRef<HTMLInputElement>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [projectToEdit, setProjectToEdit] = useState<ProjectResponse | null>(null);
  const [projectToDelete, setProjectToDelete] = useState<ProjectResponse | null>(null);
  const [selectedProjectIds, setSelectedProjectIds] = useState<Set<string>>(new Set());
  const [bulkDeleteOpen, setBulkDeleteOpen] = useState(false);
  const [bulkDeleteError, setBulkDeleteError] = useState<string | null>(null);
  const [bulkDeleteNotice, setBulkDeleteNotice] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [publicRepositoryImportOpen, setPublicRepositoryImportOpen] = useState(false);
  const [publicRepositoryImportNotice, setPublicRepositoryImportNotice] = useState<string | null>(
    null,
  );

  const orgRole = effectiveOrgRole(me, organization.id);
  const canCreateProject = roleSatisfies(orgRole, "security_lead");
  const isAdmin = roleSatisfies(orgRole, "admin");

  const projectsQuery = useQuery({
    queryKey: ["projects", organization.slug],
    queryFn: () => api.listProjects(organization.slug),
  });
  const securityGatesQuery = useQuery({
    queryKey: ["security-gates", organization.slug],
    queryFn: () => api.listSecurityGates(organization.slug),
  });
  const publicScmSettingsQuery = useQuery({
    queryKey: ["public-scm-settings", organization.slug],
    queryFn: () => api.getPublicScmSettings(organization.slug),
    enabled: canCreateProject,
    retry: false,
  });
  const projects = projectsQuery.data ?? [];
  const securityGates = securityGatesQuery.data ?? [];
  const selectedProjects = projects.filter((project) => selectedProjectIds.has(project.id));
  const selectedProjectCount = selectedProjects.length;
  const allProjectsSelected = projects.length > 0 && selectedProjectCount === projects.length;
  const bulkDeleteLimitExceeded = selectedProjectCount > MAX_BULK_PROJECT_DELETE;
  const availableTagKeys = useMemo(
    () => [...new Set(projects.flatMap((project) => Object.keys(project.tags ?? {})))].sort(),
    [projects],
  );

  useEffect(() => {
    const availableProjectIds = new Set(projects.map((project) => project.id));
    setSelectedProjectIds((current) => {
      if ([...current].every((projectId) => availableProjectIds.has(projectId))) return current;
      return new Set([...current].filter((projectId) => availableProjectIds.has(projectId)));
    });
  }, [projects]);

  useEffect(() => {
    if (selectAllCheckboxRef.current) {
      selectAllCheckboxRef.current.indeterminate =
        selectedProjectCount > 0 && !allProjectsSelected;
    }
  }, [allProjectsSelected, selectedProjectCount]);

  const deleteMutation = useMutation({
    mutationFn: (projectSlug: string) => api.deleteProject(organization.slug, projectSlug),
    onSuccess: () => {
      setProjectToDelete(null);
      setDeleteError(null);
      void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
    },
    onError: (error) => {
      setProjectToDelete(null);
      setDeleteError(
        error instanceof ApiClientError ? error.message : "Erreur lors de la suppression.",
      );
    },
  });

  const bulkDeleteMutation = useMutation({
    mutationFn: (projectIds: string[]) => api.bulkDeleteProjects(organization.slug, projectIds),
    onSuccess: ({ deleted_count: deletedCount }) => {
      setBulkDeleteOpen(false);
      setBulkDeleteError(null);
      setSelectedProjectIds(new Set());
      setBulkDeleteNotice(
        `${deletedCount} projet${deletedCount === 1 ? "" : "s"} supprimé${deletedCount === 1 ? "" : "s"}.`,
      );
      void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
    },
    onError: (error) => {
      setBulkDeleteError(
        error instanceof ApiClientError ? error.message : "Erreur lors de la suppression groupée.",
      );
    },
  });

  const deletionPending = deleteMutation.isPending || bulkDeleteMutation.isPending;

  function setProjectSelected(projectId: string, selected: boolean) {
    setBulkDeleteNotice(null);
    setBulkDeleteError(null);
    setSelectedProjectIds((current) => {
      const next = new Set(current);
      if (selected) next.add(projectId);
      else next.delete(projectId);
      return next;
    });
  }

  function setAllProjectsSelected(selected: boolean) {
    setBulkDeleteNotice(null);
    setBulkDeleteError(null);
    setSelectedProjectIds(
      selected ? new Set(projects.map((project) => project.id)) : new Set(),
    );
  }

  function openCreateEditor() {
    setProjectToEdit(null);
    setEditorOpen(true);
  }

  function openEditEditor(project: ProjectResponse) {
    setProjectToEdit(project);
    setEditorOpen(true);
  }

  function closeEditor() {
    setEditorOpen(false);
    setProjectToEdit(null);
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {isAdmin && (
        <PublicScmSettingsPanel
          organization={organization}
          settings={publicScmSettingsQuery.data}
          isLoading={publicScmSettingsQuery.isPending}
          isError={publicScmSettingsQuery.isError}
        />
      )}
      {canCreateProject && (
        <section className="cc-card" data-testid="public-scm-import-section">
          <div
            style={{
              display: "flex",
              alignItems: "flex-start",
              justifyContent: "space-between",
              gap: 12,
              flexWrap: "wrap",
            }}
          >
            <div>
              <h2 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
                Ajouter un dépôt public
              </h2>
              <p style={{ margin: "5px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
                Vérifiez un dépôt public sur GitHub.com ou GitLab.com, puis créez son projet Ephor.
              </p>
            </div>
            <button
              type="button"
              className="cc-btn cc-btn-primary"
              data-testid="open-public-repository-import"
              onClick={() => {
                setPublicRepositoryImportNotice(null);
                setPublicRepositoryImportOpen(true);
              }}
              disabled={
                publicScmSettingsQuery.isPending ||
                publicScmSettingsQuery.isError ||
                !publicScmSettingsQuery.data?.enabled
              }
            >
              <Plus size={13} /> Importer un dépôt public
            </button>
          </div>
          {publicScmSettingsQuery.isPending && (
            <p role="status" style={{ margin: "10px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
              Vérification des paramètres…
            </p>
          )}
          {publicScmSettingsQuery.isError && (
            <p role="alert" style={{ margin: "10px 0 0", color: "var(--st-open-fg)", fontSize: 12 }}>
              Impossible de vérifier si les dépôts publics sont activés.
            </p>
          )}
          {publicScmSettingsQuery.data && !publicScmSettingsQuery.data.enabled && (
            <p role="status" style={{ margin: "10px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
              Cette fonctionnalité est désactivée. Un Admin peut l’activer dans les paramètres
              ci-dessus.
            </p>
          )}
          {publicRepositoryImportNotice && (
            <p role="status" style={{ margin: "10px 0 0", color: "var(--st-mitigated-fg)", fontSize: 12 }}>
              {publicRepositoryImportNotice}
            </p>
          )}
        </section>
      )}
      <section className="cc-card" data-testid="projects-table-card">
        <div className="cc-projects-header">
          <div>
            <h2 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
              Projets de {organization.name} ({projects.length})
            </h2>
            {securityGatesQuery.isError && (
            <p className="cc-wizard-feedback" role="alert">
              Impossible de charger les Security Gates ; leur sélection est temporairement indisponible.
            </p>
            )}
            {deleteError && (
              <p className="cc-wizard-feedback" role="alert">
                {deleteError}
              </p>
            )}
            {bulkDeleteNotice && (
              <p className="cc-wizard-feedback" role="status">
                {bulkDeleteNotice}
              </p>
            )}
          </div>
          {canCreateProject && (
            <button
              type="button"
              className="cc-btn cc-btn-primary"
              data-testid="open-project-create-modal"
              onClick={openCreateEditor}
            >
              <Plus size={13} /> Créer un projet
            </button>
          )}
        </div>
        {isAdmin && selectedProjectCount > 0 && (
          <div
            className="cc-projects-bulk-actions"
            data-testid="project-bulk-actions"
            role="group"
            aria-label="Actions groupées sur les projets"
          >
            <span role="status" aria-live="polite">
              {selectedProjectCount} projet{selectedProjectCount === 1 ? "" : "s"} sélectionné
              {selectedProjectCount === 1 ? "" : "s"}
            </span>
            <div className="cc-projects-bulk-actions-buttons">
              {bulkDeleteLimitExceeded && (
                <span className="cc-projects-bulk-limit" role="alert">
                  Sélectionnez au maximum {MAX_BULK_PROJECT_DELETE} projets par action.
                </span>
              )}
              <button
                type="button"
                className="cc-btn cc-btn-danger"
                data-testid="bulk-delete-projects"
                onClick={() => {
                  setBulkDeleteError(null);
                  setBulkDeleteOpen(true);
                }}
                disabled={deletionPending || bulkDeleteLimitExceeded}
              >
                <Trash2 size={12} /> Supprimer les projets sélectionnés
              </button>
              <button
                type="button"
                className="cc-btn"
                data-testid="clear-project-selection"
                onClick={() => setAllProjectsSelected(false)}
                disabled={deletionPending}
              >
                Tout désélectionner
              </button>
            </div>
          </div>
        )}
        {projectsQuery.isLoading ? (
          <div style={{ fontSize: 12.5, color: "var(--text-muted)" }} role="status">
            Chargement des projets…
          </div>
        ) : projects.length === 0 ? (
          <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
            Aucun projet enregistré.
          </div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
              <thead>
                <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                  {isAdmin && (
                    <th className="cc-project-select-cell" style={{ padding: "7px 8px" }}>
                      <input
                        ref={selectAllCheckboxRef}
                        type="checkbox"
                        className="cc-project-select-checkbox"
                        data-testid="select-all-projects"
                        aria-label="Sélectionner tous les projets"
                        aria-checked={
                          selectedProjectCount > 0 && !allProjectsSelected
                            ? "mixed"
                            : allProjectsSelected
                        }
                        checked={allProjectsSelected}
                        onChange={(event) => setAllProjectsSelected(event.currentTarget.checked)}
                        disabled={deletionPending}
                      />
                    </th>
                  )}
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Projet</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Intégration</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Branche défaut</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Subpath</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Security Gate</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Tags</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {projects.map((project) => {
                  const tags = Object.entries(project.tags ?? {});
                  const scmProvider = scmProviderLabel(project.scm_provider);
                  const scmSourceLabel =
                    scmProvider && project.is_public_scm ? `${scmProvider} public` : scmProvider;
                  const canEdit = roleSatisfies(
                    effectiveProjectRole(me, organization.id, project.id),
                    "security_lead",
                  );
                  return (
                    <tr
                      key={project.id}
                      data-testid={`project-row-${project.slug}`}
                      style={{ borderBottom: "1px solid var(--border-row)" }}
                    >
                      {isAdmin && (
                        <td className="cc-project-select-cell" style={{ padding: "8px" }}>
                          <input
                            type="checkbox"
                            className="cc-project-select-checkbox"
                            data-testid={`select-project-${project.slug}`}
                            aria-label={`Sélectionner le projet ${project.name}`}
                            checked={selectedProjectIds.has(project.id)}
                            onChange={(event) =>
                              setProjectSelected(project.id, event.currentTarget.checked)
                            }
                            disabled={deletionPending}
                          />
                        </td>
                      )}
                      <td style={{ padding: "8px" }}>
                        <div style={{ fontWeight: 600, color: "var(--text-strong)" }}>
                          {project.name}
                        </div>
                        <div className="font-mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                          {project.slug}
                        </div>
                      </td>
                      <td style={{ padding: "8px" }}>
                        {scmSourceLabel ? (
                          <div>
                            <span
                              className="cc-chip"
                              data-testid={`project-integration-${project.slug}`}
                              title={project.scm_repo_full_name ?? undefined}
                            >
                              {scmSourceLabel}
                            </span>
                            {project.scm_repo_full_name && (
                              <div
                                className="font-mono"
                                style={{
                                  marginTop: 3,
                                  fontSize: 10.5,
                                  color: "var(--text-muted)",
                                }}
                              >
                                {project.scm_repo_full_name}
                              </div>
                            )}
                          </div>
                        ) : (
                          <span style={{ color: "var(--text-muted)" }}>—</span>
                        )}
                      </td>
                      <td className="font-mono" style={{ padding: "8px" }}>
                        {project.default_branch}
                      </td>
                      <td className="font-mono" style={{ padding: "8px", color: "var(--text-muted)" }}>
                        {project.subpath || "—"}
                      </td>
                      <td style={{ padding: "8px" }}>
                        {project.effective_security_gate_name ||
                          (project.quality_gate_min_severity
                            ? `Legacy override (${project.quality_gate_min_severity.toUpperCase()})`
                            : `Default (${project.effective_quality_gate_min_severity.toUpperCase()})`)}
                      </td>
                      <td style={{ padding: "8px" }}>
                        {tags.length > 0 ? (
                          <div
                            className="cc-project-tag-chips"
                            aria-label={`Tags du projet ${project.slug}`}
                          >
                            {tags.map(([key, value]) => (
                              <span
                                key={key}
                                className="cc-chip"
                                data-testid={`project-tag-display-${project.slug}-${key}`}
                              >
                                <span className="font-mono">{key}</span>: {value}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span style={{ color: "var(--text-muted)" }}>—</span>
                        )}
                      </td>
                      <td style={{ padding: "8px" }}>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {canEdit && (
                            <button
                              type="button"
                              className="cc-btn"
                              data-testid={`edit-project-${project.slug}`}
                              onClick={() => openEditEditor(project)}
                            >
                              <Pencil size={12} /> Modifier
                            </button>
                          )}
                          {isAdmin && (
                            <button
                              type="button"
                              className="cc-btn cc-btn-danger"
                              data-testid={`delete-project-${project.slug}`}
                              onClick={() => setProjectToDelete(project)}
                              disabled={deletionPending}
                              title="Supprimer le projet"
                            >
                              <Trash2 size={12} /> Supprimer
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ProjectEditorModal
        open={editorOpen}
        organization={organization}
        project={projectToEdit}
        securityGates={securityGates}
        canManageSecurityGates={
          isAdmin && !securityGatesQuery.isLoading && !securityGatesQuery.isError
        }
        availableTagKeys={availableTagKeys}
        existingProjectSlugs={projectsQuery.data?.map((project) => project.slug) ?? null}
        onClose={closeEditor}
        onSaved={() => {
          void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
          void queryClient.invalidateQueries({ queryKey: ["security-gates", organization.slug] });
          void queryClient.invalidateQueries({ queryKey: ["alerts"] });
        }}
      />

      {publicRepositoryImportOpen && (
        <PublicRepositoryImportModal
          organization={organization}
          enabled={publicScmSettingsQuery.data?.enabled === true}
          existingProjectSlugs={projectsQuery.data?.map((project) => project.slug) ?? null}
          projectsLoading={projectsQuery.isPending}
          projectsError={projectsQuery.isError}
          onClose={() => setPublicRepositoryImportOpen(false)}
          onImported={(message) => {
            setPublicRepositoryImportNotice(message);
            setPublicRepositoryImportOpen(false);
            void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
          }}
        />
      )}

      <ConfirmDialog
        open={Boolean(projectToDelete)}
        title="Supprimer le projet ?"
        description={
          projectToDelete ? (
            <>
              Le projet <strong>{projectToDelete.name}</strong> (
              <code className="font-mono">{projectToDelete.slug}</code>) ainsi que ses scans,
              alertes, décisions de triage et jetons scopés à ce projet seront définitivement
              supprimés.
            </>
          ) : null
        }
        confirmLabel="Supprimer"
        pendingLabel="Suppression…"
        pending={deleteMutation.isPending}
        onCancel={() => setProjectToDelete(null)}
        onConfirm={() => {
          if (projectToDelete) deleteMutation.mutate(projectToDelete.slug);
        }}
      />

      <ConfirmDialog
        open={bulkDeleteOpen}
        title={`Supprimer ${selectedProjectCount} projet${selectedProjectCount === 1 ? "" : "s"} ?`}
        description={
          <>
            Vous allez supprimer définitivement {selectedProjectCount} projet
            {selectedProjectCount === 1 ? "" : "s"} :{" "}
            <strong>
              {selectedProjects
                .slice(0, 5)
                .map((project) => `${project.name} (${project.slug})`)
                .join(", ")}
              {selectedProjectCount > 5 ? ` et ${selectedProjectCount - 5} autres` : ""}
            </strong>
            . Leurs scans, alertes, décisions de triage et jetons scopés seront également
            supprimés.
            {bulkDeleteError && (
              <>
                <br />
                <span role="alert">{bulkDeleteError}</span>
              </>
            )}
          </>
        }
        confirmLabel={`Supprimer ${selectedProjectCount} projet${selectedProjectCount === 1 ? "" : "s"}`}
        pendingLabel="Suppression en cours…"
        pending={bulkDeleteMutation.isPending}
        onCancel={() => {
          setBulkDeleteOpen(false);
          setBulkDeleteError(null);
        }}
        onConfirm={() => {
          if (selectedProjectCount === 0 || bulkDeleteLimitExceeded) {
            setBulkDeleteError("La sélection n’est pas valide pour cette suppression.");
            return;
          }
          bulkDeleteMutation.mutate(selectedProjects.map((project) => project.id));
        }}
      />
    </div>
  );
}
