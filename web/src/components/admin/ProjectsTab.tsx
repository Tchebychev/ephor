import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FolderPlus, Trash2 } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type { ProjectResponse, QualityGateSeverity } from "../../types/domain";
import { effectiveOrgRole, roleSatisfies } from "../../types/domain";
import { ConfirmDialog } from "../ConfirmDialog";

const SEVERITIES: QualityGateSeverity[] = ["info", "low", "medium", "high", "critical"];

export function ProjectsTab({ me, organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [defaultBranch, setDefaultBranch] = useState("main");
  const [subpath, setSubpath] = useState("");
  const [qgOverride, setQgOverride] = useState<string>("");
  const [formError, setFormError] = useState<string | null>(null);
  const [projectToDelete, setProjectToDelete] = useState<ProjectResponse | null>(null);

  const isAdmin = roleSatisfies(effectiveOrgRole(me, organization.id), "admin");

  const projectsQuery = useQuery({
    queryKey: ["projects", organization.slug],
    queryFn: () => api.listProjects(organization.slug),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      api.createProject(organization.slug, {
        slug: slug.trim(),
        name: name.trim(),
        default_branch: defaultBranch.trim() || "main",
        subpath: subpath.trim() || null,
        quality_gate_min_severity: qgOverride
          ? (qgOverride as QualityGateSeverity)
          : null,
      }),
    onSuccess: () => {
      setSlug("");
      setName("");
      setDefaultBranch("main");
      setSubpath("");
      setQgOverride("");
      setFormError(null);
      void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
    },
    onError: (err) => {
      setFormError(err instanceof ApiClientError ? err.message : "Erreur lors de la création.");
    },
  });

  const updateQgMutation = useMutation({
    mutationFn: ({ proj, severity }: { proj: ProjectResponse; severity: string }) =>
      api.updateProject(organization.slug, proj.slug, {
        quality_gate_min_severity: severity ? (severity as QualityGateSeverity) : null,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (projectSlug: string) => api.deleteProject(organization.slug, projectSlug),
    onSuccess: () => {
      setProjectToDelete(null);
      void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
    },
    onError: (err) => {
      setProjectToDelete(null);
      setFormError(err instanceof ApiClientError ? err.message : "Erreur lors de la suppression.");
    },
  });

  const projects = projectsQuery.data ?? [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <section className="cc-card">
        <h3 style={{ margin: "0 0 10px", fontSize: 14, color: "var(--text-strong)" }}>
          Créer un Project
        </h3>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            createMutation.mutate();
          }}
          style={{
            display: "grid",
            gridTemplateColumns: "160px 1fr 130px 150px 150px auto",
            gap: 8,
            alignItems: "center",
          }}
        >
          <input
            className="cc-input font-mono"
            data-testid="project-slug-input"
            placeholder="slug (ex. billing)"
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
            required
          />
          <input
            className="cc-input"
            data-testid="project-name-input"
            placeholder="Nom du projet"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
          <input
            className="cc-input font-mono"
            placeholder="Branche (main)"
            value={defaultBranch}
            onChange={(e) => setDefaultBranch(e.target.value)}
          />
          <input
            className="cc-input font-mono"
            placeholder="Subpath (optionnel)"
            value={subpath}
            onChange={(e) => setSubpath(e.target.value)}
          />
          <select
            className="cc-input"
            value={qgOverride}
            onChange={(e) => setQgOverride(e.target.value)}
          >
            <option value="">QG: Hérité ({organization.quality_gate_min_severity})</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                QG: {s.toUpperCase()}
              </option>
            ))}
          </select>
          <button
            type="submit"
            className="cc-btn cc-btn-primary"
            data-testid="create-project-btn"
            disabled={createMutation.isPending}
          >
            <FolderPlus size={13} /> Créer
          </button>
        </form>
        {formError && (
          <div style={{ fontSize: 12, color: "#f87171", marginTop: 8 }}>{formError}</div>
        )}
      </section>

      <section className="cc-card" data-testid="projects-table-card">
        <h3 style={{ margin: "0 0 12px", fontSize: 14, color: "var(--text-strong)" }}>
          Projets de {organization.name} ({projects.length})
        </h3>
        {projects.length === 0 ? (
          <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
            Aucun projet enregistré.
          </div>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Projet</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Branche défaut</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Subpath</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Quality Gate</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {projects.map((p) => (
                <tr
                  key={p.id}
                  data-testid={`project-row-${p.slug}`}
                  style={{ borderBottom: "1px solid var(--border-row)" }}
                >
                  <td style={{ padding: "8px" }}>
                    <div style={{ fontWeight: 600, color: "var(--text-strong)" }}>{p.name}</div>
                    <div className="font-mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {p.slug}
                    </div>
                  </td>
                  <td className="font-mono" style={{ padding: "8px" }}>
                    {p.default_branch}
                  </td>
                  <td className="font-mono" style={{ padding: "8px", color: "var(--text-muted)" }}>
                    {p.subpath || "—"}
                  </td>
                  <td style={{ padding: "8px" }}>
                    <select
                      className="cc-input"
                      aria-label={`Quality Gate pour ${p.slug}`}
                      value={p.quality_gate_min_severity ?? ""}
                      onChange={(e) =>
                        updateQgMutation.mutate({ proj: p, severity: e.target.value })
                      }
                      style={{ padding: "4px 7px", fontSize: 12 }}
                    >
                      <option value="">
                        Hérité ({p.effective_quality_gate_min_severity.toUpperCase()})
                      </option>
                      {SEVERITIES.map((s) => (
                        <option key={s} value={s}>
                          {s.toUpperCase()}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td style={{ padding: "8px" }}>
                    {isAdmin && (
                      <button
                        type="button"
                        className="cc-btn"
                        data-testid={`delete-project-${p.slug}`}
                        onClick={() => setProjectToDelete(p)}
                        disabled={deleteMutation.isPending}
                        title="Supprimer le projet"
                      >
                        <Trash2 size={12} /> Supprimer
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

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
