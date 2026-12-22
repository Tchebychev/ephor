import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CalendarClock, Eye, Pause, Pencil, Play, Plus, Save, Trash2, X } from "lucide-react";

import { api, ApiClientError } from "../api/client";
import type {
  Organization,
  PreviewScanScheduleResponse,
  ProjectResponse,
  ScanScheduleResponse,
} from "../types/domain";
import { formatTimestamp, gitReferenceLabel } from "../types/domain";
import { ConfirmDialog } from "./ConfirmDialog";

interface ProjectScanSchedulesSectionProps {
  organization: Organization;
  project: ProjectResponse;
  canManage: boolean;
}

const CRON_PRESETS: { label: string; expr: string }[] = [
  { label: "Toutes les 6 h", expr: "0 */6 * * *" },
  { label: "Quotidien 02:00", expr: "0 2 * * *" },
  { label: "Hebdo lun. 03:00", expr: "0 3 * * 1" },
];

const COMMON_TIMEZONES = [
  "UTC",
  "Europe/Paris",
  "Europe/London",
  "America/New_York",
  "America/Los_Angeles",
  "Asia/Tokyo",
];

type PillarKey = "sast" | "sca" | "secrets";

const ALL_PILLARS: Record<PillarKey, boolean> = {
  sast: true,
  sca: true,
  secrets: true,
};

function pillarsRecordFromList(list: string[]): Record<PillarKey, boolean> {
  return {
    sast: list.includes("sast"),
    sca: list.includes("sca"),
    secrets: list.includes("secrets"),
  };
}

export function ProjectScanSchedulesSection({
  organization,
  project,
  canManage,
}: ProjectScanSchedulesSectionProps) {
  const queryClient = useQueryClient();
  const [editingId, setEditingId] = useState<string | null>(null);
  const [cronExpr, setCronExpr] = useState("0 2 * * *");
  const [timezone, setTimezone] = useState("UTC");
  const [refKind, setRefKind] = useState<"branch" | "tag">("branch");
  const [refName, setRefName] = useState("");
  const [selectedPillars, setSelectedPillars] = useState<Record<PillarKey, boolean>>(ALL_PILLARS);
  const [preview, setPreview] = useState<PreviewScanScheduleResponse | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [scheduleToDelete, setScheduleToDelete] = useState<ScanScheduleResponse | null>(null);

  const chosenPillars = (["sast", "sca", "secrets"] as const).filter((p) => selectedPillars[p]);

  const resetForm = () => {
    setEditingId(null);
    setCronExpr("0 2 * * *");
    setTimezone("UTC");
    setRefKind("branch");
    setRefName("");
    setSelectedPillars(ALL_PILLARS);
    setPreview(null);
  };

  const startEditing = (sched: ScanScheduleResponse) => {
    setEditingId(sched.id);
    setCronExpr(sched.cron_expr);
    setTimezone(sched.timezone);
    setRefKind(sched.ref_kind);
    setRefName(sched.ref_short_name ?? "");
    setSelectedPillars(pillarsRecordFromList(sched.pillars));
    setPreview(null);
    setFeedback(null);
  };

  const schedulesQuery = useQuery({
    queryKey: ["project-scan-schedules", organization.slug, project.slug],
    queryFn: () => api.listScanSchedules(organization.slug, project.slug),
  });

  const previewMutation = useMutation({
    mutationFn: () =>
      api.previewScanSchedule(organization.slug, {
        cron_expr: cronExpr.trim(),
        timezone: timezone.trim() || "UTC",
      }),
    onSuccess: (res) => {
      setPreview(res);
      setFeedback(null);
    },
    onError: (err) => {
      setPreview(null);
      setFeedback({
        kind: "err",
        text:
          err instanceof ApiClientError || err instanceof Error
            ? err.message
            : "Expression cron ou fuseau horaire invalide.",
      });
    },
  });

  const saveMutation = useMutation({
    mutationFn: () => {
      if (chosenPillars.length === 0) {
        throw new Error("Sélectionnez au moins un pilier (SAST, SCA ou Secrets).");
      }
      if (refKind === "tag" && !refName.trim()) {
        throw new Error("Indiquez un nom de tag explicite lorsque le type vaut « Tag ».");
      }
      if (editingId) {
        return api.updateScanSchedule(organization.slug, project.slug, editingId, {
          cron_expr: cronExpr.trim(),
          timezone: timezone.trim() || "UTC",
          ref_kind: refKind,
          ref_name: refName.trim(),
          pillars: chosenPillars,
        });
      }
      return api.createScanSchedule(organization.slug, project.slug, {
        cron_expr: cronExpr.trim(),
        timezone: timezone.trim() || "UTC",
        ref_kind: refKind,
        ref_name: refName.trim() || null,
        pillars: chosenPillars,
        enabled: true,
      });
    },
    onSuccess: () => {
      const wasEditing = Boolean(editingId);
      resetForm();
      setFeedback({
        kind: "ok",
        text: wasEditing ? "Planification cron mise à jour." : "Planification cron créée.",
      });
      void queryClient.invalidateQueries({
        queryKey: ["project-scan-schedules", organization.slug, project.slug],
      });
    },
    onError: (err) => {
      setFeedback({
        kind: "err",
        text:
          err instanceof ApiClientError || err instanceof Error
            ? err.message
            : "Impossible d’enregistrer la planification.",
      });
    },
  });

  const toggleMutation = useMutation({
    mutationFn: (schedule: ScanScheduleResponse) =>
      api.updateScanSchedule(organization.slug, project.slug, schedule.id, {
        enabled: !schedule.enabled,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["project-scan-schedules", organization.slug, project.slug],
      });
    },
    onError: (err) => {
      setFeedback({
        kind: "err",
        text:
          err instanceof ApiClientError || err instanceof Error
            ? err.message
            : "Impossible de modifier la planification.",
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (scheduleId: string) =>
      api.deleteScanSchedule(organization.slug, project.slug, scheduleId),
    onSuccess: () => {
      if (scheduleToDelete && editingId === scheduleToDelete.id) {
        resetForm();
      }
      setScheduleToDelete(null);
      void queryClient.invalidateQueries({
        queryKey: ["project-scan-schedules", organization.slug, project.slug],
      });
    },
    onError: (err) => {
      setScheduleToDelete(null);
      setFeedback({
        kind: "err",
        text:
          err instanceof ApiClientError || err instanceof Error
            ? err.message
            : "Impossible de supprimer la planification.",
      });
    },
  });

  const schedules = schedulesQuery.data ?? [];

  return (
    <div
      data-testid="project-scan-schedules-section"
      style={{ display: "flex", flexDirection: "column", gap: 10 }}
    >
      {canManage && (
        <form
          data-testid="create-scan-schedule-form"
          onSubmit={(e) => {
            e.preventDefault();
            setFeedback(null);
            saveMutation.mutate();
          }}
          style={{
            display: "flex",
            flexDirection: "column",
            gap: 8,
            padding: "8px 10px",
            borderRadius: 6,
            border: "1px solid var(--border-subtle)",
            background: "var(--bg-canvas)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
              {editingId ? "Modification de la planification · Raccourcis cron :" : "Raccourcis cron :"}
            </span>
            {CRON_PRESETS.map((preset) => (
              <button
                key={preset.expr}
                type="button"
                className="cc-btn"
                data-testid={`cron-preset-${preset.expr.replace(/[^a-zA-Z0-9]/g, "_")}`}
                onClick={() => {
                  setCronExpr(preset.expr);
                  setFeedback(null);
                }}
                style={{ padding: "2px 7px", fontSize: 11 }}
              >
                {preset.label}
              </button>
            ))}
          </div>

          <div style={{ display: "flex", alignItems: "flex-end", gap: 8, flexWrap: "wrap" }}>
            <label style={{ display: "flex", flexDirection: "column", gap: 3, fontSize: 11.5 }}>
              Expression cron (5 champs POSIX, ≥ 1 h)
              <input
                className="cc-input font-mono"
                data-testid="schedule-cron-input"
                placeholder="0 2 * * *"
                value={cronExpr}
                onChange={(e) => setCronExpr(e.target.value)}
                required
                style={{ height: 30, fontSize: 12, width: 170 }}
              />
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 3, fontSize: 11.5 }}>
              Fuseau IANA
              <input
                className="cc-input font-mono"
                data-testid="schedule-timezone-input"
                list="ephor-iana-timezones"
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
                required
                style={{ height: 30, fontSize: 12, width: 160 }}
              />
              <datalist id="ephor-iana-timezones">
                {COMMON_TIMEZONES.map((tz) => (
                  <option key={tz} value={tz} />
                ))}
              </datalist>
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 3, fontSize: 11.5 }}>
              Type
              <select
                className="cc-input"
                data-testid="schedule-ref-kind-select"
                value={refKind}
                onChange={(e) => setRefKind(e.target.value as "branch" | "tag")}
                style={{ height: 30, fontSize: 12 }}
              >
                <option value="branch">Branche</option>
                <option value="tag">Tag</option>
              </select>
            </label>
            <label style={{ display: "flex", flexDirection: "column", gap: 3, fontSize: 11.5 }}>
              {refKind === "tag"
                ? "Nom du tag (requis)"
                : `Référence (vide = ${project.default_branch})`}
              <input
                className="cc-input font-mono"
                data-testid="schedule-ref-name-input"
                placeholder={refKind === "tag" ? "ex. v1.2.3" : project.default_branch}
                required={refKind === "tag"}
                value={refName}
                onChange={(e) => setRefName(e.target.value)}
                style={{ height: 30, fontSize: 12, width: 160 }}
              />
            </label>
            <fieldset
              style={{
                border: "none",
                margin: 0,
                padding: 0,
                display: "flex",
                alignItems: "center",
                gap: 8,
                height: 30,
                fontSize: 12,
              }}
            >
              <legend className="sr-only">Piliers de la planification</legend>
              {(
                [
                  ["sast", "SAST"],
                  ["sca", "SCA"],
                  ["secrets", "Secrets"],
                ] as const
              ).map(([key, label]) => (
                <label
                  key={key}
                  style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
                >
                  <input
                    type="checkbox"
                    data-testid={`schedule-pillar-${key}`}
                    checked={selectedPillars[key]}
                    onChange={(e) =>
                      setSelectedPillars((prev) => ({ ...prev, [key]: e.target.checked }))
                    }
                  />
                  {label}
                </label>
              ))}
            </fieldset>
            <button
              type="button"
              className="cc-btn"
              data-testid="schedule-preview-btn"
              disabled={previewMutation.isPending}
              onClick={() => previewMutation.mutate()}
              style={{ height: 30, fontSize: 12 }}
            >
              <Eye size={12} /> Aperçu
            </button>
            <button
              type="submit"
              className="cc-btn cc-btn-primary"
              data-testid={editingId ? "schedule-save-btn" : "schedule-create-btn"}
              disabled={saveMutation.isPending || chosenPillars.length === 0}
              style={{ height: 30, fontSize: 12 }}
            >
              {editingId ? (
                <>
                  <Save size={12} /> Enregistrer
                </>
              ) : (
                <>
                  <Plus size={12} /> Ajouter
                </>
              )}
            </button>
            {editingId && (
              <button
                type="button"
                className="cc-btn"
                data-testid="schedule-cancel-edit-btn"
                onClick={resetForm}
                style={{ height: 30, fontSize: 12 }}
              >
                <X size={12} /> Annuler
              </button>
            )}
          </div>

          {preview && (
            <div
              data-testid="schedule-preview-list"
              style={{ fontSize: 11.5, color: "var(--text-secondary)" }}
            >
              <strong>5 prochaines exécutions ({preview.timezone}) :</strong>{" "}
              {preview.next_runs.map((iso) => formatTimestamp(iso)).join(" · ")}
            </div>
          )}
        </form>
      )}

      {feedback && (
        <p
          className="cc-wizard-feedback"
          role={feedback.kind === "err" ? "alert" : "status"}
          data-testid="schedule-feedback"
          style={{ margin: 0 }}
        >
          {feedback.text}
        </p>
      )}

      {schedules.length === 0 ? (
        <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
          Aucune planification cron configurée pour ce projet.
        </div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table
            data-testid="scan-schedules-table"
            style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}
          >
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Cron / Fuseau</th>
                <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Cible</th>
                <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Piliers</th>
                <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Prochaine exécution</th>
                <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Statut</th>
                {canManage && (
                  <th style={{ padding: "5px 8px", color: "var(--text-dim)" }}>Actions</th>
                )}
              </tr>
            </thead>
            <tbody>
              {schedules.map((sched) => (
                <tr
                  key={sched.id}
                  data-testid={`scan-schedule-row-${sched.id}`}
                  style={{ borderBottom: "1px solid var(--border-row)" }}
                >
                  <td className="font-mono" style={{ padding: "6px 8px", fontSize: 11.5 }}>
                    <CalendarClock size={11} style={{ marginRight: 5, verticalAlign: "middle" }} />
                    {sched.cron_expr} · {sched.timezone}
                  </td>
                  <td className="font-mono" style={{ padding: "6px 8px", fontSize: 11.5 }}>
                    {sched.git_ref
                      ? gitReferenceLabel(sched.git_ref)
                      : `Branche défaut (${project.default_branch})`}
                  </td>
                  <td className="font-mono" style={{ padding: "6px 8px", fontSize: 11.5 }}>
                    {sched.pillars.join(", ")}
                  </td>
                  <td style={{ padding: "6px 8px", color: "var(--text-muted)", fontSize: 11.5 }}>
                    {formatTimestamp(sched.next_run_at)}
                  </td>
                  <td style={{ padding: "6px 8px" }}>
                    <span
                      className={
                        sched.enabled
                          ? "cc-conn-badge cc-conn-badge-ok"
                          : "cc-conn-badge cc-conn-badge-untested"
                      }
                    >
                      {sched.enabled ? "Active" : "En pause"}
                    </span>
                  </td>
                  {canManage && (
                    <td style={{ padding: "6px 8px" }}>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <button
                          type="button"
                          className="cc-btn"
                          data-testid={`edit-schedule-${sched.id}`}
                          onClick={() => startEditing(sched)}
                          style={{ padding: "2px 7px", fontSize: 11 }}
                        >
                          <Pencil size={10} /> Modifier
                        </button>
                        <button
                          type="button"
                          className="cc-btn"
                          data-testid={`toggle-schedule-${sched.id}`}
                          disabled={toggleMutation.isPending}
                          onClick={() => toggleMutation.mutate(sched)}
                          style={{ padding: "2px 7px", fontSize: 11 }}
                        >
                          {sched.enabled ? <Pause size={10} /> : <Play size={10} />}
                          {sched.enabled ? "Mettre en pause" : "Réactiver"}
                        </button>
                        <button
                          type="button"
                          className="cc-btn cc-btn-danger"
                          data-testid={`delete-schedule-${sched.id}`}
                          disabled={deleteMutation.isPending}
                          onClick={() => setScheduleToDelete(sched)}
                          style={{ padding: "2px 7px", fontSize: 11 }}
                        >
                          <Trash2 size={10} /> Supprimer
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(scheduleToDelete)}
        title="Supprimer cette planification cron ?"
        description={
          scheduleToDelete ? (
            <>
              La planification <code className="font-mono">{scheduleToDelete.cron_expr}</code> (
              {scheduleToDelete.timezone}) sera définitivement supprimée.
            </>
          ) : null
        }
        confirmLabel="Supprimer"
        pendingLabel="Suppression…"
        pending={deleteMutation.isPending}
        onCancel={() => setScheduleToDelete(null)}
        onConfirm={() => {
          if (scheduleToDelete) deleteMutation.mutate(scheduleToDelete.id);
        }}
      />
    </div>
  );
}
