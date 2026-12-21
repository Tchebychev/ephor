import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type { ProjectResponse } from "../../types/domain";
import { effectiveOrgRole, effectiveProjectRole, roleSatisfies } from "../../types/domain";
import { ConfirmDialog } from "../ConfirmDialog";
import { ProjectEditorModal } from "./ProjectEditorModal";

export function ProjectsTab({ me, organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const [editorOpen, setEditorOpen] = useState(false);
  const [projectToEdit, setProjectToEdit] = useState<ProjectResponse | null>(null);
  const [projectToDelete, setProjectToDelete] = useState<ProjectResponse | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const orgRole = effectiveOrgRole(me, organization.id);
  const canCreateProject = roleSatisfies(orgRole, "security_lead");
  const isAdmin = roleSatisfies(orgRole, "admin");

  const projectsQuery = useQuery({
    queryKey: ["projects", organization.slug],
    queryFn: () => api.listProjects(organization.slug),
  });
  const projects = projectsQuery.data ?? [];
  const availableTagKeys = useMemo(
    () => [...new Set(projects.flatMap((project) => Object.keys(project.tags ?? {})))].sort(),
    [projects],
  );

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
      <section className="cc-card" data-testid="projects-table-card">
        <div className="cc-projects-header">
          <div>
            <h2 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
              Projets de {organization.name} ({projects.length})
            </h2>
            {deleteError && (
              <p className="cc-wizard-feedback" role="alert">
                {deleteError}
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
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Projet</th>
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
                      <td style={{ padding: "8px" }}>
                        <div style={{ fontWeight: 600, color: "var(--text-strong)" }}>
                          {project.name}
                        </div>
                        <div className="font-mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                          {project.slug}
                        </div>
                      </td>
                      <td className="font-mono" style={{ padding: "8px" }}>
                        {project.default_branch}
                      </td>
                      <td className="font-mono" style={{ padding: "8px", color: "var(--text-muted)" }}>
                        {project.subpath || "—"}
                      </td>
                      <td style={{ padding: "8px" }}>
                        {project.quality_gate_min_severity
                          ? project.quality_gate_min_severity.toUpperCase()
                          : `Default (${project.effective_quality_gate_min_severity.toUpperCase()})`}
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
                              disabled={deleteMutation.isPending}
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
        availableTagKeys={availableTagKeys}
        onClose={closeEditor}
        onSaved={() => {
          void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
          void queryClient.invalidateQueries({ queryKey: ["alerts"] });
        }}
      />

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
    </div>
  );
}
