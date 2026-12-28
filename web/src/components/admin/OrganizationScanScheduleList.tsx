import { Pause, Pencil, Play, Trash2 } from "lucide-react";

import type { OrganizationScanScheduleResponse, ProjectResponse } from "../../types/domain";
import { formatTimestamp, gitReferenceLabel } from "../../types/domain";
import { ConfirmDialog } from "../ConfirmDialog";

export interface OrganizationScanScheduleListProps {
  schedules: OrganizationScanScheduleResponse[];
  projects: ProjectResponse[];
  isLoading: boolean;
  isError: boolean;
  isToggling: boolean;
  scheduleToDelete: OrganizationScanScheduleResponse | null;
  deleting: boolean;
  onEdit: (schedule: OrganizationScanScheduleResponse) => void;
  onToggle: (schedule: OrganizationScanScheduleResponse) => void;
  onDeleteRequest: (schedule: OrganizationScanScheduleResponse) => void;
  onDeleteCancel: () => void;
  onDeleteConfirm: () => void;
}

function projectName(projects: ProjectResponse[], projectId: string): string {
  const project = projects.find((candidate) => candidate.id === projectId);
  return project ? `${project.name} (${project.slug})` : projectId;
}

export function OrganizationScanScheduleList({
  schedules,
  projects,
  isLoading,
  isError,
  isToggling,
  scheduleToDelete,
  deleting,
  onEdit,
  onToggle,
  onDeleteRequest,
  onDeleteCancel,
  onDeleteConfirm,
}: OrganizationScanScheduleListProps) {
  return (
    <section className="cc-card" data-testid="organization-scan-schedules-list">
      <h2 style={{ margin: "0 0 10px", fontSize: 14, color: "var(--text-strong)" }}>
        Planifications ({schedules.length})
      </h2>
      {isLoading ? (
        <p role="status">Chargement des planifications…</p>
      ) : isError ? (
        <p role="alert">Impossible de charger les planifications de cette organisation.</p>
      ) : schedules.length === 0 ? (
        <p style={{ margin: 0, color: "var(--text-muted)", fontSize: 12 }}>
          Aucune planification organisationnelle configurée.
        </p>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {schedules.map((schedule) => (
            <article
              key={schedule.id}
              className="cc-conn-card"
              data-testid={`organization-scan-schedule-${schedule.id}`}
            >
              <div className="cc-conn-card-main">
                <div className="cc-conn-card-top">
                  <span className="font-mono">{schedule.cron_expr}</span>
                  <span
                    className={
                      schedule.enabled
                        ? "cc-conn-badge cc-conn-badge-ok"
                        : "cc-conn-badge cc-conn-badge-untested"
                    }
                  >
                    {schedule.enabled ? "Active" : "En pause"}
                  </span>
                </div>
                <div className="cc-conn-card-summary">
                  {schedule.timezone} · {schedule.pillars.map((pillar) => pillar.toUpperCase()).join(", ")}
                </div>
                <div className="cc-conn-card-meta">
                  Référence : {schedule.git_ref ? gitReferenceLabel(schedule.git_ref) : "Branche par défaut de chaque projet"}
                </div>
                <div className="cc-conn-card-meta">
                  {schedule.all_projects
                    ? `Tous les projets actuels (${schedule.project_ids.length})`
                    : schedule.project_ids.map((id) => projectName(projects, id)).join(", ")}
                </div>
                <div className="cc-conn-card-meta">
                  Prochaine exécution : {schedule.next_run_at ? formatTimestamp(schedule.next_run_at) : "Aucun projet ciblé"}
                  {schedule.last_run_at ? ` · Dernier lancement : ${formatTimestamp(schedule.last_run_at)}` : ""}
                </div>
              </div>
              <div className="cc-conn-card-actions">
                <button
                  type="button"
                  className="cc-btn"
                  data-testid={`edit-organization-scan-schedule-${schedule.id}`}
                  onClick={() => onEdit(schedule)}
                >
                  <Pencil size={12} /> Modifier
                </button>
                <button
                  type="button"
                  className="cc-btn"
                  data-testid={`toggle-organization-scan-schedule-${schedule.id}`}
                  disabled={isToggling}
                  onClick={() => onToggle(schedule)}
                >
                  {schedule.enabled ? <Pause size={12} /> : <Play size={12} />}
                  {schedule.enabled ? "Mettre en pause" : "Activer"}
                </button>
                <button
                  type="button"
                  className="cc-btn cc-btn-danger"
                  data-testid={`delete-organization-scan-schedule-${schedule.id}`}
                  onClick={() => onDeleteRequest(schedule)}
                >
                  <Trash2 size={12} /> Supprimer
                </button>
              </div>
            </article>
          ))}
        </div>
      )}
      <ConfirmDialog
        open={scheduleToDelete !== null}
        title="Supprimer cette planification ?"
        description={`La planification ${scheduleToDelete?.cron_expr ?? ""} et ses cibles seront supprimées.`}
        confirmLabel="Supprimer"
        pending={deleting}
        onCancel={onDeleteCancel}
        onConfirm={onDeleteConfirm}
      />
    </section>
  );
}
