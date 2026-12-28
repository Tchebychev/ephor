import type { FormEvent } from "react";
import { CalendarClock, Save, X } from "lucide-react";

import type { PreviewScanScheduleResponse, ProjectResponse } from "../../types/domain";
import { formatTimestamp } from "../../types/domain";
import { OrganizationScanScheduleProjectPicker } from "./OrganizationScanScheduleProjectPicker";

const CRON_PRESETS = [
  { label: "Toutes les 6 h", expr: "0 */6 * * *" },
  { label: "Quotidien 02:00", expr: "0 2 * * *" },
  { label: "Hebdo lun. 03:00", expr: "0 3 * * 1" },
];

const TIMEZONES = ["UTC", "Europe/Paris", "Europe/London", "America/New_York", "Asia/Tokyo"];

export interface OrganizationScanScheduleFormProps {
  editing: boolean;
  canManageAllProjects: boolean;
  manageableProjects: ProjectResponse[];
  projectsLoading: boolean;
  projectsError: boolean;
  cronExpr: string;
  timezone: string;
  scope: "selected" | "all";
  projectSearch: string;
  selectedProjectIds: string[];
  preview: PreviewScanScheduleResponse | null;
  previewPending: boolean;
  savePending: boolean;
  canSave: boolean;
  feedback: { kind: "ok" | "err"; text: string } | null;
  onCronChange: (value: string) => void;
  onTimezoneChange: (value: string) => void;
  onScopeChange: (value: "selected" | "all") => void;
  onProjectSearchChange: (value: string) => void;
  onToggleProject: (projectId: string) => void;
  onPreview: () => void;
  onCancel: () => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}

export function OrganizationScanScheduleForm({
  editing,
  canManageAllProjects,
  manageableProjects,
  projectsLoading,
  projectsError,
  cronExpr,
  timezone,
  scope,
  projectSearch,
  selectedProjectIds,
  preview,
  previewPending,
  savePending,
  canSave,
  feedback,
  onCronChange,
  onTimezoneChange,
  onScopeChange,
  onProjectSearchChange,
  onToggleProject,
  onPreview,
  onCancel,
  onSubmit,
}: OrganizationScanScheduleFormProps) {
  return (
    <section className="cc-card">
      <div className="cc-admin-section-header">
        <div>
          <h2 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
            Planification cron par organisation
          </h2>
          <p style={{ margin: "5px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
            Chaque échéance crée un ScanJob pour les projets ciblés. « Tous » prend un instantané
            des projets actuels. Les projets doivent être liés à un SCM autorisant les ScanJobs.
          </p>
        </div>
      </div>

      <form
        data-testid="organization-scan-schedule-form"
        onSubmit={onSubmit}
        style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 12 }}
      >
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
          {CRON_PRESETS.map((preset) => (
            <button
              key={preset.expr}
              type="button"
              className="cc-chip"
              data-testid={`organization-cron-preset-${preset.expr.replace(/[^a-zA-Z0-9]/g, "_")}`}
              onClick={() => onCronChange(preset.expr)}
            >
              {preset.label}
            </button>
          ))}
        </div>

        <div className="cc-project-editor-fields">
          <label className="cc-wizard-field" style={{ fontSize: 12 }}>
            <span>Expression cron (5 champs POSIX, intervalle ≥ 1 h)</span>
            <input
              className="cc-input font-mono"
              data-testid="organization-scan-schedule-cron"
              value={cronExpr}
              onChange={(event) => onCronChange(event.currentTarget.value)}
              required
              style={{ fontSize: 12 }}
            />
          </label>
          <label className="cc-wizard-field" style={{ fontSize: 12 }}>
            <span>Fuseau horaire</span>
            <select
              className="cc-input"
              data-testid="organization-scan-schedule-timezone"
              value={timezone}
              onChange={(event) => onTimezoneChange(event.currentTarget.value)}
              style={{ fontSize: 12 }}
            >
              {TIMEZONES.map((zone) => (
                <option value={zone} key={zone}>
                  {zone}
                </option>
              ))}
            </select>
          </label>
        </div>

        <fieldset style={{ border: 0, padding: 0, margin: 0 }}>
          <legend style={{ fontSize: 12, marginBottom: 6 }}>Projets ciblés</legend>
          <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <input
                type="radio"
                name="organization-scan-schedule-scope"
                data-testid="organization-scan-schedule-scope-selected"
                checked={scope === "selected"}
                onChange={() => onScopeChange("selected")}
              />
              Projets sélectionnés
            </label>
            {canManageAllProjects && (
              <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <input
                  type="radio"
                  name="organization-scan-schedule-scope"
                  data-testid="organization-scan-schedule-scope-all"
                  checked={scope === "all"}
                  onChange={() => onScopeChange("all")}
                />
                Tous les projets actuels de l’organisation
              </label>
            )}
          </div>
        </fieldset>

        {scope === "selected" && (
          <OrganizationScanScheduleProjectPicker
            projects={manageableProjects}
            loading={projectsLoading}
            error={projectsError}
            search={projectSearch}
            selectedProjectIds={selectedProjectIds}
            onSearchChange={onProjectSearchChange}
            onToggleProject={onToggleProject}
          />
        )}

        {scope === "all" && (
          <p style={{ margin: 0, color: "var(--text-muted)", fontSize: 11.5 }}>
            Les projets ajoutés plus tard ne seront pas inclus automatiquement.
          </p>
        )}

        {preview && (
          <div role="status" data-testid="organization-scan-schedule-preview">
            Prochaines exécutions :{" "}
            {preview.next_runs.map(formatTimestamp).join(" · ")}
          </div>
        )}
        {feedback && (
          <p
            role={feedback.kind === "err" ? "alert" : "status"}
            style={{
              margin: 0,
              color: feedback.kind === "err" ? "var(--st-open-fg)" : "var(--st-mitigated-fg)",
            }}
          >
            {feedback.text}
          </p>
        )}

        <div className="cc-dialog-actions">
          <button
            type="button"
            className="cc-btn"
            data-testid="preview-organization-scan-schedule"
            onClick={onPreview}
            disabled={previewPending || !cronExpr.trim()}
          >
            <CalendarClock size={12} />
            {previewPending ? "Calcul…" : "Prévisualiser"}
          </button>
          {editing && (
            <button type="button" className="cc-btn" onClick={onCancel}>
              <X size={12} /> Annuler la modification
            </button>
          )}
          <button
            type="submit"
            className="cc-btn cc-btn-primary"
            data-testid="save-organization-scan-schedule"
            disabled={!canSave || savePending}
          >
            {savePending ? "Enregistrement…" : <><Save size={12} /> {editing ? "Mettre à jour" : "Créer la planification"}</>}
          </button>
        </div>
      </form>
    </section>
  );
}
